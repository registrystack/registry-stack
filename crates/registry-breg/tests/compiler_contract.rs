#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use registry_breg::artifacts::REGISTRY_METADATA_ARTIFACT_PATH;
use registry_breg::compiler::{
    compile_project, compile_project_with_assets, deployment_diagnostics, module_digest,
    module_digest_with_assets, CompileProfile,
};
use registry_breg::contract::{
    parse_module_json, parse_module_yaml, parse_project_json, parse_project_yaml,
    ActionExecutionSource, ActionSource, BatchSource, Classification, ComparisonOperator,
    ConstraintSource, DerivedFieldSource, DerivedSource, FieldTypeSource,
    ManifestProjectionEntitySource, ModuleAssetSource, ModuleLockSource, Operation,
    PackageIdentitySource, ReferenceDelete, RegistryModule, ReviewAuthoritySource,
    MODULE_API_VERSION, MODULE_KIND,
};
use registry_breg::diagnostics::{CompileFailure, DiagnosticSeverity};
use registry_breg::generated_ddl::DdlStatementKind;
use registry_breg::model::{
    CompiledMetadataInventory, CompiledQueryFilterOperator, CompiledQueryKind,
    CompiledQuerySortDirection, CompiledQueryTemporalSemantics, CompiledRevisionKind,
    MAX_REVISION_HISTORY_RECORDS,
};
use registry_manifest_core::{compile_manifest, AccessRights, FieldType, MetadataManifest};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use serde_json::{json, Value};

#[path = "support/source_bytes.rs"]
mod source_bytes;

/// An edit a test applies to a fixture project before reading it.
type ProjectEdit = Box<dyn Fn(&mut Value)>;

fn asset_project() -> registry_breg::contract::RegistryProject {
    acceptance_project("asset-site-placement")
}

fn asset_modules() -> Vec<RegistryModule> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/asset-site-placement/modules")
        .join("asset-site-placement-core/module.yaml");
    let bytes = fs::read(path).expect("committed acceptance module is readable");
    vec![parse_module_yaml(&bytes).expect("acceptance module follows the authoring contract")]
}

fn acceptance_project(domain: &str) -> registry_breg::contract::RegistryProject {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance")
        .join(domain)
        .join("registry.yaml");
    let bytes = fs::read(path).expect("committed acceptance fixture is readable");
    parse_project_yaml(&bytes).expect("acceptance fixture follows the authoring contract")
}

fn compile_json(source: &[u8]) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    let project = parse_project_json(source).expect("source shape parses");
    compile_project(&project, &[], CompileProfile::Authoring)
}

fn compile_json_with_assets(
    source: &[u8],
    assets: Vec<ModuleAssetSource>,
) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    let project = parse_project_json(source).expect("source shape parses");
    compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring)
}

const MULTI_DATASET_PROJECT: &[u8] = br#"{"datasets":{"people": {}, "residences": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"multi-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://registry.example.test/multi"},
          "manifestProjection":{
            "accessProfile":"reader",
            "classificationCeiling":"restricted",
            "catalog":{"baseUrl":"https://registry.example.test/multi","title":"Multi Registry","publisher":{"id":"multi-authority","name":"Registry Authority","iri":"https://registry.example.test/authority"}},
            "authorities":[
              {"id":"multi-authority","name":"Registry Authority","iri":"https://registry.example.test/authority"},
              {"id":"service-agency","name":"Service Agency","authorityType":"http://purl.org/adms/publishertype/NationalAuthority"}
            ],
            "publicServices":[{"id":"multi-service","title":"Registry service","competentAuthority":"service-agency"}],
            "datasets":[
              {"id":"people","iri":"https://identity.example.test/datasets/people","title":"People","version":"2026.1"},
              {"id":"residences","title":"Residences","accessProfile":"reader","classificationCeiling":"internal"}
            ],
            "dataServices":[{"id":"registry-api","title":"Registry API","endpointUrl":"https://registry.example.test/v1","servesDatasets":["people","residences"]}],
            "distributions":[{"id":"people-json","dataset":"people","accessService":"registry-api","mediaType":"application/json"}]
          },
          "recordTypes":{
            "person": {"primaryDataset":"people","route":"people","mutationMode":"mutable","classification":"restricted","fields":[{"id":"name","type":"string","maximumLength":100,"classification":"restricted"}]},
            "residence": {"primaryDataset":"residences","route":"residences","mutationMode":"mutable","classification":"internal","fields":[
              {"id":"place","type":"string","maximumLength":100,"classification":"internal"},
              {"id":"resident","type":"reference","target":"person","classification":"internal"}
            ]}
          },
          "accessProfiles":{"reader": {"default":true,"principalClaim":"sub","requiredScopes":["registry.read"],"permissions":{
            "records":[
              {"recordType":"person","operations":["get","list"],"readableFields":["name"], "rowBoundaries": "unrestricted"},
              {"recordType":"residence","operations":["get","list"],"readableFields":["place","resident"], "rowBoundaries": "unrestricted"}
            ]
          }}}
        }"#;

fn multi_dataset_project() -> registry_breg::contract::RegistryProject {
    parse_project_json(MULTI_DATASET_PROJECT).expect("multi-dataset source parses")
}

fn authored_display_project() -> registry_breg::contract::RegistryProject {
    parse_project_yaml(include_bytes!(
        "../../../products/breg/fixtures/authoring-display/registry.yaml"
    ))
    .expect("the authored-display fixture parses")
}

fn presentation_extension_module() -> RegistryModule {
    parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"presentation","version":"1",
          "extendRecordTypes":{"entry":{"accessProfiles":{"module-reader": {"principalClaim":"registry_principal","requiredScopes":["directory:read"],
               "operations":["get"],"readableFields":["code"],"rowBoundaries":"unrestricted"
             }},
             "hooks":[{
               "id":"module-entry-created","phase":"after","trigger":"created","projection":["code"],
               "handler":{"type":"url","destinationId":"entry-events"}
             }]}}
        }"#,
    )
    .expect("the presentation extension module parses")
}

fn add_presentation_module(project: &mut registry_breg::contract::RegistryProject) {
    project.modules.push(ModuleLockSource {
        id: "presentation".to_owned(),
        version: "1".to_owned(),
        digest: None,
    });
}

#[test]
fn manifest_projection_text_is_one_string_or_a_language_mapping() {
    let title = "project.manifestProjection.catalog.title";
    let project = |written: Value| {
        let mut value: Value =
            serde_json::from_slice(MULTI_DATASET_PROJECT).expect("fixture is JSON");
        value["manifestProjection"]["catalog"]["title"] = written;
        parse_project_yaml(&serde_json::to_vec(&value).expect("fixture serializes"))
    };
    for accepted in [
        json!("Multi Registry"),
        json!({"en":"Multi Registry","fr":"Registre"}),
    ] {
        project(accepted).expect("each text form is read");
    }
    for (written, code, path) in [
        (
            json!(["Multi Registry"]),
            "config.invalid-type",
            title.to_owned(),
        ),
        (
            json!({"en":["Multi Registry"]}),
            "config.expected-string",
            format!("{title}.en"),
        ),
    ] {
        let failure = project(written).expect_err("a malformed text is refused");
        let refused = failure
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(refused, vec![(code, path.as_str())], "{failure:?}");
    }
}

#[test]
fn manifest_endpoint_description_is_an_http_url() {
    let project = |written: &str| {
        let mut value: Value =
            serde_json::from_slice(MULTI_DATASET_PROJECT).expect("fixture is JSON");
        value["manifestProjection"]["dataServices"][0]["endpointDescription"] = json!(written);
        parse_project_yaml(&serde_json::to_vec(&value).expect("fixture serializes"))
    };
    for accepted in [
        "https://registry.example.test/openapi.json",
        "https://registry.example.test/openapi\u{202e}.json",
    ] {
        let project = project(accepted).expect("the endpoint description is read as source text");
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("an endpoint description URL follows Manifest URL rules");
    }
    let refused = "API description";
    let project = project(refused).expect("the endpoint description is read as source text");
    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("Manifest compilation refuses a non-URL endpoint description");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.path == "project.manifestProjection.dataServices[0].endpointDescription"
        })
        .unwrap_or_else(|| panic!("endpoint description refusal is located: {failure:?}"));
    assert_eq!(diagnostic.code, "breg.manifest-projection.invalid");
    assert!(!diagnostic.message.contains(refused));
}

#[test]
fn directly_constructed_display_text_is_validated_across_source_shapes() {
    let unsafe_text = "reordered\u{202e}".to_owned();
    let mut project = multi_dataset_project();
    project.project.identity.label = Some(unsafe_text.clone());
    project.datasets[0].description = Some(unsafe_text.clone());
    project.review_authorities.push(ReviewAuthoritySource {
        id: "review-main".to_owned(),
        protocol: "id.registrystack.org/protocols/review/v1".to_owned(),
        label: Some(unsafe_text.clone()),
        description: None,
        title_field: None,
    });
    project.entities[0].description = Some(unsafe_text.clone());
    project.entities[0].fields[0].label = Some(unsafe_text.clone());
    project.entities[0].derived.push(DerivedSource {
        id: "summary".to_owned(),
        sql: "sql/summary.sql".to_owned(),
        key: "id".to_owned(),
        fields: vec![DerivedFieldSource {
            id: "score".to_owned(),
            api_name: None,
            field_type: FieldTypeSource::Int64,
            classification: Classification::Internal,
            label: None,
            description: Some(unsafe_text.clone()),
            title_field: None,
        }],
    });
    let mut action: ActionSource = serde_json::from_value(json!({
        "id": "rename-person",
        "execution": {"mode": "immediate"},
        "inputs": [{
            "id": "name",
            "type": "string",
            "maximumLength": 100,
            "classification": "restricted"
        }],
        "plan": {"type": "fixed", "effects": [{
            "id": "person",
            "target": {"recordType": "person"},
            "operation": "create",
            "set": {"name": {"fromInput": "name"}}
        }]}
    }))
    .expect("a fixed action parses before direct display mutation");
    action.label = Some(unsafe_text.clone());
    action.inputs[0].description = Some(unsafe_text.clone());
    project.actions.push(action);

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("directly constructed unsafe display text is refused");
    let mut paths = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.display-text.invalid")
        .map(|diagnostic| diagnostic.path.as_str())
        .collect::<Vec<_>>();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            "actions[id=rename-person].inputs[id=name].description",
            "actions[id=rename-person].label",
            "datasets[id=people].description",
            "project.project.label",
            "recordTypes[id=person].derived[id=summary].fields[id=score].description",
            "recordTypes[id=person].description",
            "recordTypes[id=person].fields[id=name].label",
            "reviewAuthorities[id=review-main].label",
        ]
    );
    assert!(failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.display-text.invalid")
        .all(|diagnostic| !diagnostic.message.contains(&unsafe_text)));
}

#[test]
fn directly_constructed_multilingual_display_and_manifest_text_is_preserved() {
    const DISPLAY: &str = "\u{200f}سجل السكان";
    const ENDPOINT_DESCRIPTION: &str =
        "https://registry.example.test/service-description\u{202e}.json";
    let mut project = multi_dataset_project();
    project.project.identity.label = Some(DISPLAY.to_owned());
    project.datasets[0].description = Some(DISPLAY.to_owned());
    project.entities[0].description = Some(DISPLAY.to_owned());
    project.entities[0].fields[0].label = Some(DISPLAY.to_owned());
    let projection = project
        .manifest_projection
        .as_mut()
        .expect("fixture has a Manifest projection");
    projection.catalog.publisher.name = DISPLAY.to_owned();
    projection.authorities[1].name = DISPLAY.to_owned();
    projection.datasets[0].owner = Some(DISPLAY.to_owned());
    projection.data_services[0].endpoint_description = Some(ENDPOINT_DESCRIPTION.to_owned());

    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("multilingual directly constructed display text compiles");
    assert_eq!(compiled.display().label.as_deref(), Some(DISPLAY));
    assert_eq!(
        compiled.entities()["person"].display.description.as_deref(),
        Some(DISPLAY)
    );
    assert_eq!(
        compiled.entities()["person"].fields["name"]
            .display
            .label
            .as_deref(),
        Some(DISPLAY)
    );
    let projection = compiled
        .manifest_projection()
        .expect("compiled projection exists");
    assert_eq!(projection.authorities["service-agency"].name, DISPLAY);
    assert_eq!(
        projection.datasets["people"].source.owner.as_deref(),
        Some(DISPLAY)
    );
    assert_eq!(
        projection.data_services["registry-api"]
            .source
            .endpoint_description
            .as_deref(),
        Some(ENDPOINT_DESCRIPTION)
    );
}

#[test]
fn directly_constructed_presentation_text_is_validated_at_each_authored_owner() {
    let unsafe_text = "reordered\u{202e}".to_owned();
    let mut project = authored_display_project();
    add_presentation_module(&mut project);
    project.access_profiles[0].label = Some(unsafe_text.clone());
    project.statistical_datasets[0].description = Some(unsafe_text.clone());
    project.entities[0].hooks[0].label = Some(unsafe_text.clone());
    let ActionExecutionSource::Proposal { proposal } = &mut project.actions[0].execution else {
        panic!("the authored-display Action is a Proposal")
    };
    proposal.hooks[0].description = Some(unsafe_text.clone());

    let mut module = presentation_extension_module();
    module.extend_entities[0].access_profiles[0].display.label = Some(unsafe_text.clone());
    module.extend_entities[0].hooks[0].description = Some(unsafe_text.clone());

    let failure = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect_err("unsafe directly constructed presentation text is refused");
    let mut paths = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.display-text.invalid")
        .map(|diagnostic| diagnostic.path.as_str())
        .collect::<Vec<_>>();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            "accessProfiles[id=directory-editor].label",
            "actions[id=register-entry].execution.proposal.hooks[id=proposal-submitted].description",
            "modules[id=presentation].extendRecordTypes[recordType=entry].accessProfiles[id=module-reader].label",
            "modules[id=presentation].extendRecordTypes[recordType=entry].hooks[id=module-entry-created].description",
            "recordTypes[id=entry].hooks[id=entry-created].label",
            "statisticalDatasets[id=entry-counts].description",
        ]
    );
    assert!(failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.display-text.invalid")
        .all(|diagnostic| !diagnostic.message.contains(&unsafe_text)));
}

#[test]
fn directly_constructed_multilingual_presentation_text_is_preserved() {
    const DISPLAY: &str = "\u{200f}سجل السكان";
    let mut project = authored_display_project();
    add_presentation_module(&mut project);
    let mut module = presentation_extension_module();
    let initial = compile_project(
        &project,
        std::slice::from_ref(&module),
        CompileProfile::Authoring,
    )
    .expect("the original presentation compiles");
    project.access_profiles[0].label = Some(DISPLAY.to_owned());
    project.statistical_datasets[0].description = Some(DISPLAY.to_owned());
    project.entities[0].hooks[0].label = Some(DISPLAY.to_owned());
    let ActionExecutionSource::Proposal { proposal } = &mut project.actions[0].execution else {
        panic!("the authored-display Action is a Proposal")
    };
    proposal.hooks[0].description = Some(DISPLAY.to_owned());

    module.extend_entities[0].access_profiles[0].display.label = Some(DISPLAY.to_owned());
    module.extend_entities[0].hooks[0].description = Some(DISPLAY.to_owned());

    let compiled = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect("multilingual directly constructed presentation text compiles");
    assert_eq!(
        compiled.access_profile_displays()[0]
            .display
            .label
            .as_deref(),
        Some(DISPLAY)
    );
    assert_eq!(
        compiled.statistical_datasets()["entry-counts"]
            .display
            .description
            .as_deref(),
        Some(DISPLAY)
    );
    let entry = &compiled.entities()["entry"];
    assert_eq!(entry.hooks["entry-created"].label.as_deref(), Some(DISPLAY));
    assert_eq!(
        entry.access_profiles["module-reader"]
            .display
            .label
            .as_deref(),
        Some(DISPLAY)
    );
    assert_eq!(
        entry.hooks["module-entry-created"].description.as_deref(),
        Some(DISPLAY)
    );
    let action = compiled
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-entry")
        .expect("the authored-display Action compiles");
    let registry_breg::model::CompiledActionExecution::Proposal { proposal } = &action.execution
    else {
        panic!("the authored-display Action remains a Proposal")
    };
    assert_eq!(
        proposal.hooks[0].display.description.as_deref(),
        Some(DISPLAY)
    );
    assert_eq!(
        entry.definition_revision,
        initial.entities()["entry"].definition_revision
    );
    assert_eq!(
        action.definition_revision,
        initial.actions().actions[0].definition_revision
    );
    #[cfg(feature = "runtime")]
    assert!(
        registry_breg::package::compiled_registry_change_set(&initial, &compiled, "previous")
            .changes
            .is_empty()
    );
}

#[test]
fn directly_constructed_manifest_display_text_is_refused_at_each_string_field() {
    let unsafe_text = "reordered\u{202e}".to_owned();
    let mut project = multi_dataset_project();
    let projection = project
        .manifest_projection
        .as_mut()
        .expect("fixture has a Manifest projection");
    projection.catalog.publisher.name = unsafe_text.clone();
    projection.authorities[1].name = unsafe_text.clone();
    projection.datasets[0].owner = Some(unsafe_text.clone());

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("directly constructed unsafe Manifest display text is refused");
    let mut paths = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.display-text.invalid")
        .map(|diagnostic| diagnostic.path.as_str())
        .collect::<Vec<_>>();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            "project.manifestProjection.authorities[1].name",
            "project.manifestProjection.catalog.publisher.name",
            "project.manifestProjection.datasets[0].owner",
        ]
    );
    assert!(failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.display-text.invalid")
        .all(|diagnostic| !diagnostic.message.contains(&unsafe_text)));
}

#[test]
fn plural_projection_compiles_resolved_membership_and_manifest_resources() {
    let compiled = compile_project(&multi_dataset_project(), &[], CompileProfile::Authoring)
        .expect("plural multi-dataset project compiles");
    let projection = compiled
        .manifest_projection()
        .expect("compiled projection exists");
    assert_eq!(
        projection.canonical_base_iri,
        "https://registry.example.test/multi"
    );
    assert_eq!(
        projection.authorities["multi-authority"].iri,
        "https://registry.example.test/authority"
    );
    assert_eq!(
        projection.authorities["service-agency"].iri,
        "https://registry.example.test/multi/authorities/service-agency"
    );
    assert_eq!(
        projection.public_services["multi-service"].competent_authority,
        "service-agency"
    );
    assert_eq!(
        projection.public_services["multi-service"].produces,
        ["people".to_owned(), "residences".to_owned()].into()
    );
    assert_eq!(
        projection.public_services["multi-service"].data_services,
        ["registry-api".to_owned()].into()
    );
    assert_eq!(
        projection.public_services["multi-service"].iri,
        "https://registry.example.test/multi/public-services/multi-service"
    );
    assert_eq!(
        projection.datasets["people"].iri,
        "https://identity.example.test/datasets/people"
    );
    assert_eq!(
        projection.datasets["residences"].iri,
        "https://registry.example.test/multi/datasets/residences"
    );
    assert_eq!(
        projection.data_services["registry-api"].iri,
        "https://registry.example.test/multi/data-services/registry-api"
    );
    assert_eq!(
        projection.distributions["people-json"].iri,
        "https://registry.example.test/multi/distributions/people-json"
    );
    assert_eq!(projection.datasets.len(), 2);
    assert_eq!(projection.entity_datasets["person"], "people");
    assert_eq!(projection.entity_datasets["residence"], "residences");
    assert!(matches!(
        &compiled.entities()["residence"].fields["resident"].field_type,
        FieldTypeSource::Reference { target, .. } if target == "person"
    ));
    assert_eq!(
        projection.datasets["residences"].effective_access_profile,
        "reader"
    );
    assert_eq!(
        projection.datasets["residences"].effective_classification_ceiling,
        Classification::Internal
    );

    let manifest_bytes = &compiled
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("Manifest artifact exists")
        .bytes;
    let manifest: MetadataManifest = serde_json::from_slice(manifest_bytes).unwrap();
    assert_eq!(manifest.authorities.len(), 2);
    assert_eq!(manifest.public_services.len(), 1);
    assert_eq!(manifest.datasets.len(), 2);
    assert_eq!(manifest.data_services[0].serves_datasets.len(), 2);
    assert_eq!(manifest.distributions[0].dataset, "people");
    assert_eq!(manifest.datasets[0].version.as_deref(), Some("2026.1"));
    let residence = manifest
        .datasets
        .iter()
        .find(|dataset| dataset.id == "residences")
        .expect("residences remains visible in the portable projection");
    assert!(residence.entities[0]
        .relationships
        .iter()
        .all(|relationship| relationship.name != "resident"));
}

fn multi_dataset_value() -> Value {
    serde_json::from_slice(MULTI_DATASET_PROJECT).expect("multi-dataset source is JSON")
}

fn compile_multi_dataset_value(
    value: &Value,
) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    let project = parse_project_json(&serde_json::to_vec(value).expect("source serializes"))
        .expect("multi-dataset source shape parses");
    compile_project(&project, &[], CompileProfile::Authoring)
}

fn projected_manifest(compiled: &registry_breg::CompiledRegistry) -> MetadataManifest {
    let bytes = &compiled
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("Manifest artifact exists")
        .bytes;
    serde_json::from_slice(bytes).expect("Manifest artifact is a Registry Manifest")
}

#[test]
fn projection_public_services_keep_single_entry_manifest_and_sql_bytes() {
    let compiled =
        compile_multi_dataset_value(&multi_dataset_value()).expect("one service compiles");
    for (path, before) in [
        (
            "generated/manifest/registry-manifest.json",
            "sha256:4720824c95f0bb744d34a7a5b340b4d44fa061c2d14965150d651741fc771803",
        ),
        (
            "generated/manifest/dcat.jsonld",
            "sha256:84d95a6dd59076d8f744966d823d3099d4158c248c12a7a7c67276478c9cd4f5",
        ),
        (
            "generated/postgres/schema.sql",
            "sha256:3c9aa2c99fe4537c739102ba52fb67dda5e5838cd39f321859ef437b17079d6e",
        ),
    ] {
        let artifact = compiled.artifacts().get(path).expect("artifact exists");
        assert_eq!(artifact.sha256, before, "{path}");
    }
    let dcat = compiled
        .artifacts()
        .get("generated/manifest/dcat.jsonld")
        .expect("dcat artifact exists");
    let dcat_text = std::str::from_utf8(&dcat.bytes).expect("dcat artifact is UTF-8");
    for forbidden in ["odrl:hasPolicy", "odrl:Offer", "odrl:use"] {
        assert!(
            !dcat_text.contains(forbidden),
            "generated/manifest/dcat.jsonld must not fabricate {forbidden} when no policy is authored"
        );
    }
}

#[test]
fn projection_public_services_publish_every_entry_in_identifier_order() {
    let mut source = multi_dataset_value();
    let services = source["manifestProjection"]["publicServices"]
        .as_array_mut()
        .unwrap();
    services.push(json!({
        "id": "alpha-service",
        "title": "Alpha Registry Service",
        "competentAuthority": "multi-authority"
    }));
    let compiled = compile_multi_dataset_value(&source).expect("two public services compile");
    let manifest = projected_manifest(&compiled);
    let ids = manifest
        .public_services
        .iter()
        .map(|service| service.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["alpha-service", "multi-service"]);
    for (service, authority) in manifest
        .public_services
        .iter()
        .zip(["multi-authority", "service-agency"])
    {
        let id = &service.id;
        assert_eq!(
            service.iri.as_deref(),
            Some(format!("https://registry.example.test/multi/public-services/{id}").as_str()),
        );
        assert_eq!(service.competent_authority.as_deref(), Some(authority));
        assert_eq!(service.produces, ["people", "residences"]);
        assert_eq!(service.data_services, ["registry-api"]);
    }

    source["manifestProjection"]["publicServices"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let reversed = compile_multi_dataset_value(&source).expect("reverse order compiles");
    for path in [
        "generated/manifest/registry-manifest.json",
        "generated/manifest/dcat.jsonld",
    ] {
        assert_eq!(
            &compiled.artifacts().get(path).unwrap().bytes,
            &reversed.artifacts().get(path).unwrap().bytes,
            "{path}"
        );
    }
}

#[test]
fn projection_public_services_refuse_old_singular_spelling() {
    let mut source = multi_dataset_value();
    let projection = source["manifestProjection"].as_object_mut().unwrap();
    let services = projection.remove("publicServices").unwrap();
    projection.insert("publicService".into(), services[0].clone());
    let failure = parse_project_yaml(&serde_json::to_vec(&source).unwrap())
        .expect_err("the old key is unknown in authored YAML");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "config.unknown-key"
                && diagnostic.path == "project.manifestProjection.publicService"
        }),
        "{:?}",
        failure.diagnostics()
    );
}

#[test]
fn projection_public_services_refuse_empty_and_duplicate_entries() {
    let mut empty = multi_dataset_value();
    empty["manifestProjection"]["publicServices"] = json!([]);
    let failure = compile_multi_dataset_value(&empty).expect_err("an empty list is refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest-projection.public-services-empty"
                && diagnostic.path == "project.manifestProjection.publicServices"
        }),
        "{failure:?}"
    );

    let mut duplicate = multi_dataset_value();
    let services = duplicate["manifestProjection"]["publicServices"]
        .as_array_mut()
        .unwrap();
    services.push(services[0].clone());
    let failure = compile_multi_dataset_value(&duplicate).expect_err("a repeated id is refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest-projection.public-service-duplicate"
                && diagnostic.path == "project.manifestProjection.publicServices[1].id"
        }),
        "{failure:?}"
    );

    let mut lookalike = duplicate;
    lookalike["manifestProjection"]["publicServices"][1]["id"] = json!("multi_service");
    let failure = parse_project_yaml(&serde_json::to_vec(&lookalike).unwrap())
        .expect_err("a separator collision is refused while parsing");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest.public-service-id-collision"
                && diagnostic.path == "project.manifestProjection.publicServices[1].id"
        }),
        "{failure:?}"
    );
}

#[test]
fn projection_public_services_keep_the_manifest_collection_limit() {
    let mut source = multi_dataset_value();
    source["manifestProjection"]["publicServices"] = Value::Array(
        (1..=256)
            .map(|index| {
                json!({
                    "id": format!("service-{index}"),
                    "title": format!("Service {index}"),
                    "competentAuthority": "service-agency",
                })
            })
            .collect(),
    );
    let compiled = compile_multi_dataset_value(&source).expect("the limit is accepted");
    assert_eq!(projected_manifest(&compiled).public_services.len(), 256);

    source["manifestProjection"]["publicServices"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "service-257",
            "title": "Service 257",
            "competentAuthority": "service-agency",
        }));
    let failure = compile_multi_dataset_value(&source).expect_err("the limit is enforced");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest-projection.invalid"
                && diagnostic.path == "project.manifestProjection.publicServices"
        }),
        "{failure:?}"
    );
}

#[test]
fn projection_names_the_competent_authority_among_declared_authorities() {
    let compiled = compile_multi_dataset_value(&multi_dataset_value())
        .expect("a projection with a declared competent authority compiles");
    let manifest = projected_manifest(&compiled);

    let authorities = manifest
        .authorities
        .iter()
        .map(|authority| {
            (
                authority.id.as_str(),
                authority.iri.as_deref(),
                authority.name.as_str(),
                authority.authority_type.as_deref(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        authorities,
        [
            (
                "multi-authority",
                Some("https://registry.example.test/authority"),
                "Registry Authority",
                None,
            ),
            (
                "service-agency",
                Some("https://registry.example.test/multi/authorities/service-agency"),
                "Service Agency",
                Some("http://purl.org/adms/publishertype/NationalAuthority"),
            ),
        ]
    );
    assert_eq!(manifest.public_services.len(), 1);
    assert_eq!(
        manifest.public_services[0].competent_authority.as_deref(),
        Some("service-agency")
    );
    assert_eq!(manifest.catalog.publisher.name, "Registry Authority");

    let metadata = compile_manifest(&manifest).expect("the projected Manifest compiles");
    let cpsv = registry_manifest_core::render_cpsv_ap(&metadata);
    let service = cpsv["@graph"]
        .as_array()
        .expect("CPSV-AP output has a graph")
        .iter()
        .find(|node| node["dcterms:identifier"] == "multi-service")
        .expect("the public service is rendered");
    assert_eq!(
        service["cv:hasCompetentAuthority"]["@id"],
        "https://registry.example.test/multi/authorities/service-agency"
    );
}

#[test]
fn projection_refuses_an_unknown_competent_authority() {
    let mut value = multi_dataset_value();
    value["manifestProjection"]["publicServices"][0]["competentAuthority"] =
        json!("missing-agency");
    let failure =
        compile_multi_dataset_value(&value).expect_err("an unknown competent authority is refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.code == "breg.manifest-projection.competent-authority-dangling"
        })
        .unwrap_or_else(|| panic!("dangling diagnostic expected: {:?}", failure.diagnostics()));
    assert_eq!(
        diagnostic.path,
        "project.manifestProjection.publicServices[0].competentAuthority"
    );
    assert_eq!(
        diagnostic.message,
        "publicServices[0].competentAuthority names `missing-agency`, which is not in manifestProjection.authorities[]"
    );
}

#[test]
fn projection_refuses_duplicate_or_absent_authorities() {
    let mut lookalike = multi_dataset_value();
    let mut repeated = lookalike["manifestProjection"]["authorities"][1].clone();
    repeated["id"] = json!("service_agency");
    lookalike["manifestProjection"]["authorities"]
        .as_array_mut()
        .expect("authorities is an array")
        .push(repeated);
    let failure = parse_project_json(&serde_json::to_vec(&lookalike).unwrap())
        .expect_err("a lookalike authority id is refused while parsing");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest.authority-id-collision"
                && diagnostic.path == "project.manifestProjection.authorities[2].id"
        }),
        "{:?}",
        failure.diagnostics()
    );

    let mut duplicate = multi_dataset_project();
    let projection = duplicate
        .manifest_projection
        .as_mut()
        .expect("fixture has a Manifest projection");
    let repeated = projection.authorities[1].clone();
    projection.authorities.push(repeated);
    let failure = compile_project(&duplicate, &[], CompileProfile::Authoring)
        .expect_err("a directly constructed duplicate authority is refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest-projection.authority-duplicate"
                && diagnostic.path == "project.manifestProjection.authorities[2].id"
        }),
        "{:?}",
        failure.diagnostics()
    );

    let mut empty = multi_dataset_value();
    empty["manifestProjection"]["authorities"] = json!([]);
    let failure = compile_multi_dataset_value(&empty).expect_err("no authority is refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest-projection.authorities-empty"
                && diagnostic.path == "project.manifestProjection.authorities"
        }),
        "{:?}",
        failure.diagnostics()
    );

    for (pointer, key) in [
        ("/manifestProjection", "authorities"),
        ("/manifestProjection/publicServices/0", "competentAuthority"),
    ] {
        let mut missing = multi_dataset_value();
        missing
            .pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .expect("projection object exists")
            .remove(key);
        let failure = parse_project_json(&serde_json::to_vec(&missing).unwrap())
            .expect_err("a projection without an identified competent authority is refused");
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "config.missing-key"
                    && diagnostic.message.contains(key)),
            "expected a parse diagnostic naming {key}: {:?}",
            failure.diagnostics()
        );
    }
}

#[test]
fn projection_refuses_malformed_authority_identity_and_name_at_parse() {
    for (field, value) in [("id", "Not An Id"), ("name", "reordered\u{202e}")] {
        let mut source = multi_dataset_value();
        source["manifestProjection"]["authorities"][1][field] = json!(value);
        let failure = parse_project_json(&serde_json::to_vec(&source).unwrap())
            .expect_err("a malformed authority is refused while parsing");
        assert!(
            failure.diagnostics().iter().any(|diagnostic| {
                diagnostic.path.contains("authorities") && !diagnostic.message.contains(value)
            }),
            "expected a parse diagnostic at the authority {field}: {:?}",
            failure.diagnostics()
        );
    }
}

#[test]
fn projection_locates_authority_identity_refusals_at_the_source_position() {
    for (member, written) in [("iri", "not an iri"), ("authorityType", "not a type")] {
        let mut source = multi_dataset_value();
        let authorities = source["manifestProjection"]["authorities"]
            .as_array_mut()
            .expect("authorities is an array");
        authorities.reverse();
        authorities[0][member] = json!(written);
        let failure = compile_multi_dataset_value(&source)
            .expect_err("a malformed authority IRI or type is refused");
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| {
                diagnostic.code == "breg.manifest-projection.invalid"
                    && diagnostic
                        .path
                        .starts_with("project.manifestProjection.authorities[")
            })
            .unwrap_or_else(|| panic!("{member} refusal is located: {failure:?}"));
        assert!(
            diagnostic
                .path
                .starts_with("project.manifestProjection.authorities[0]."),
            "{member} refusal names the source index: {}",
            diagnostic.path
        );
        assert!(!diagnostic.message.contains(written));
    }
}

#[test]
fn projection_names_the_unresolved_competent_authority_in_the_message() {
    let mut value = multi_dataset_value();
    value["manifestProjection"]["publicServices"][0]["competentAuthority"] =
        json!("missing-agency");
    let failure =
        compile_multi_dataset_value(&value).expect_err("an unknown competent authority is refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.code == "breg.manifest-projection.competent-authority-dangling"
        })
        .expect("dangling diagnostic expected");
    assert!(
        diagnostic.message.contains("missing-agency"),
        "{}",
        diagnostic.message
    );
}

#[test]
fn yaml_projection_refuses_a_repeated_authority_id_with_a_located_diagnostic() {
    let mut value = multi_dataset_value();
    let repeated = value["manifestProjection"]["authorities"][1].clone();
    value["manifestProjection"]["authorities"]
        .as_array_mut()
        .expect("authorities is an array")
        .push(repeated);
    // JSON is a YAML subset, so the YAML entry point reads the serialized fixture.
    let project = parse_project_yaml(&serde_json::to_vec(&value).expect("fixture serializes"))
        .expect("duplicate ids are a compile finding");
    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("a repeated authority id is refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest-projection.authority-duplicate"
                && diagnostic.path == "project.manifestProjection.authorities[2].id"
        }),
        "{:?}",
        failure.diagnostics()
    );
}

fn cross_dataset_reference_project() -> Value {
    json!({
      "datasets":{"sources": {}, "targets": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{
        "id":"cross-dataset-reference",
        "version":"1",
        "defaultLanguage":"en",
        "canonicalBaseIri":"https://cross-dataset-reference.example.test"
      },
      "manifestProjection":{
        "accessProfile":"reader",
        "classificationCeiling":"public",
        "catalog":{
          "baseUrl":"https://cross-dataset-reference.example.test",
          "title":"Cross-dataset reference",
          "publisher":{"id":"publisher","name":"Publisher"}
        },
        "authorities":[{"id":"publisher","name":"Publisher"}],
        "publicServices":[{"id":"registry-service","title":"Registry service","competentAuthority":"publisher"}],
        "datasets":[
          {"id":"sources","title":"Sources"},
          {"id":"targets","title":"Targets"}
        ],
        "dataServices":[{
          "id":"registry-api",
          "title":"Registry API",
          "endpointUrl":"https://cross-dataset-reference.example.test/v1",
          "servesDatasets":["sources","targets"]
        }]
      },
      "recordTypes":{
        "source": {
          "primaryDataset":"sources",
          "route":"sources",
          "mutationMode":"create-only",
          "classification":"public",
          "fields":[{
            "id":"target",
            "type":"reference",
            "target":"target",
            "classification":"public"
          }]
        },
        "target": {
          "primaryDataset":"targets",
          "route":"targets",
          "mutationMode":"create-only",
          "classification":"public",
          "fields":[{
            "id":"label",
            "type":"string",
            "maximumLength":64,
            "classification":"public"
          }]
        },
        "visible-target-member": {
          "primaryDataset":"targets",
          "route":"visible-target-members",
          "mutationMode":"create-only",
          "classification":"public",
          "fields":[{
            "id":"label",
            "type":"string",
            "maximumLength":64,
            "classification":"public"
          }]
        }
      },
      "accessProfiles":{"reader": {
        "principalClaim":"sub",
        "requiredScopes":["registry.read"],
        "permissions":{"records":[
          {
            "recordType":"source",
            "operations":["get"],
            "readableFields":["target"],
            "rowBoundaries":"unrestricted"
          },
          {
            "recordType":"target",
            "operations":["get"],
            "readableFields":["label"],
            "rowBoundaries":"unrestricted"
          },
          {
            "recordType":"visible-target-member",
            "operations":["get"],
            "readableFields":["label"],
            "rowBoundaries":"unrestricted"
          }
        ]}
      }}
    })
}

fn compile_cross_dataset_reference(source: &Value) -> registry_breg::CompiledRegistry {
    compile_json(&serde_json::to_vec(source).expect("fixture serializes"))
        .unwrap_or_else(|failure| panic!("fixture compiles: {:?}", failure.diagnostics()))
}

#[test]
fn manifest_projection_warns_when_an_admitted_cross_dataset_reference_is_omitted() {
    let compiled = compile_cross_dataset_reference(&cross_dataset_reference_project());
    let findings = compiled
        .findings()
        .iter()
        .filter(|finding| {
            finding.code == "breg.manifest-projection.cross-dataset-reference-omitted"
        })
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), 1, "findings: {:?}", compiled.findings());
    assert_eq!(findings[0].severity, DiagnosticSeverity::Finding);
    assert_eq!(findings[0].path, "recordTypes[id=source].fields[id=target]");
    assert!(findings[0].message.contains("different dataset"));
    assert!(findings[0].message.contains("same projected dataset"));

    let runtime_field = &compiled.entities()["source"].fields["target"];
    assert!(matches!(
        &runtime_field.field_type,
        FieldTypeSource::Reference { target, .. } if target == "target"
    ));
    let artifact = compiled
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("Manifest projection is generated");
    let manifest: MetadataManifest =
        serde_json::from_slice(&artifact.bytes).expect("Manifest projection parses");
    let source = manifest
        .datasets
        .iter()
        .find(|dataset| dataset.id == "sources")
        .and_then(|dataset| {
            dataset
                .entities
                .iter()
                .find(|entity| entity.name == "source")
        })
        .expect("source endpoint is projected");
    assert!(source.relationships.is_empty());
}

#[test]
fn manifest_projection_cross_dataset_warning_never_reveals_concealed_members() {
    let cases: [(&str, ProjectEdit); 9] = [
        (
            "profile",
            Box::new(|source| {
                source["manifestProjection"]["datasets"][1]["accessProfile"] =
                    json!("other-reader");
                source["accessProfiles"]["other-reader"] = json!({
                  "principalClaim":"sub",
                  "requiredScopes":["other.read"],
                  "permissions":{"records":[
                    {
                      "recordType":"target",
                      "operations":["get"],
                      "readableFields":["label"],
                      "rowBoundaries":"unrestricted"
                    },
                    {
                      "recordType":"visible-target-member",
                      "operations":["get"],
                      "readableFields":["label"],
                      "rowBoundaries":"unrestricted"
                    }
                  ]}
                });
            }),
        ),
        (
            "field classification",
            Box::new(|source| {
                source["recordTypes"]["source"]["fields"][0]["classification"] = json!("internal");
            }),
        ),
        (
            "field",
            Box::new(|source| {
                source["accessProfiles"]["reader"]["permissions"]["records"][0]["readableFields"] =
                    json!([]);
            }),
        ),
        (
            "target dataset",
            Box::new(|source| {
                source["manifestProjection"]["datasets"][1]["classificationCeiling"] =
                    json!("internal");
            }),
        ),
        (
            "target endpoint classification",
            Box::new(|source| {
                source["recordTypes"]["target"]["classification"] = json!("internal");
                source["recordTypes"]["target"]["fields"][0]["classification"] = json!("internal");
            }),
        ),
        (
            "source endpoint classification",
            Box::new(|source| {
                source["recordTypes"]["source"]["classification"] = json!("internal");
                source["recordTypes"]["source"]["fields"][0]["classification"] = json!("internal");
            }),
        ),
        (
            "source dataset",
            Box::new(|source| {
                source["manifestProjection"]["datasets"][0]["classificationCeiling"] =
                    json!("internal");
            }),
        ),
        (
            "source endpoint operations",
            Box::new(|source| {
                source["accessProfiles"]["reader"]["permissions"]["records"][0]["operations"] =
                    json!(["create"]);
                source["accessProfiles"]["reader"]["permissions"]["records"][0]["writableFields"] =
                    json!(["target"]);
            }),
        ),
        (
            "target endpoint operations",
            Box::new(|source| {
                source["accessProfiles"]["reader"]["permissions"]["records"][1]["operations"] =
                    json!(["create"]);
                source["accessProfiles"]["reader"]["permissions"]["records"][1]["writableFields"] =
                    json!(["label"]);
            }),
        ),
    ];

    for (name, edit) in cases {
        let mut source = cross_dataset_reference_project();
        edit(&mut source);
        let compiled = compile_cross_dataset_reference(&source);
        assert!(
            compiled.findings().iter().all(|finding| finding.code
                != "breg.manifest-projection.cross-dataset-reference-omitted"),
            "{name} concealment produced a finding: {:?}",
            compiled.findings()
        );
    }
}

#[test]
fn manifest_projection_warns_across_narrower_datasets_in_one_publication_context() {
    let mut source = cross_dataset_reference_project();
    source["manifestProjection"]["classificationCeiling"] = json!("internal");
    source["manifestProjection"]["datasets"][0]["classificationCeiling"] = json!("public");
    source["manifestProjection"]["datasets"][1]["classificationCeiling"] = json!("internal");

    let compiled = compile_cross_dataset_reference(&source);
    assert!(compiled.findings().iter().any(|finding| {
        finding.code == "breg.manifest-projection.cross-dataset-reference-omitted"
            && finding.path == "recordTypes[id=source].fields[id=target]"
    }));
}

#[test]
fn manifest_projection_excludes_every_protected_resource_from_public_bytes() {
    let mut project = parse_project_json(
        br#"{"datasets":{"protected-records": {}, "public-records": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"classified-catalog","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://catalog.example.test"},
          "manifestProjection":{
            "accessProfile":"public-reader",
            "classificationCeiling":"public",
            "catalog":{"baseUrl":"https://catalog.example.test","title":"Classified Catalog","publisher":{"id":"catalog-authority","name":"Catalog Authority"}},
            "authorities":[{"id":"catalog-authority","name":"Catalog Authority"}],
            "publicServices":[
              {"id":"catalog-service","title":"Catalog service","competentAuthority":"catalog-authority"},
              {"id":"catalog-support","title":"Catalog support","competentAuthority":"catalog-authority"}
            ],
            "datasets":[
              {"id":"public-records","title":"Public records","accessProfile":"public-reader","classificationCeiling":"public"},
              {"id":"protected-records","title":"Protected records title","accessProfile":"protected-reader","classificationCeiling":"restricted"}
            ],
            "dataServices":[
              {"id":"public-api","title":"Public API","endpointUrl":"https://catalog.example.test/public","servesDatasets":["public-records"]},
              {"id":"protected-api","title":"Protected API title","endpointUrl":"https://protected.example.test/private","servesDatasets":["protected-records"]}
            ],
            "distributions":[
              {"id":"public-json","dataset":"public-records","accessService":"public-api","downloadUrl":"https://catalog.example.test/public.ndjson"},
              {"id":"protected-json","dataset":"protected-records","accessService":"protected-api","downloadUrl":"https://protected.example.test/private.ndjson","title":"Protected distribution title"}
            ]
          },
          "recordTypes":{
            "public-record": {"primaryDataset":"public-records","route":"public-records","mutationMode":"create-only","classification":"public","fields":[
              {"id":"label","type":"string","maximumLength":64,"classification":"public"},
              {"id":"protected-link","type":"reference","target":"protected-record","classification":"public"}
            ]},
            "protected-record": {"primaryDataset":"protected-records","route":"protected-records","mutationMode":"create-only","classification":"restricted","fields":[
              {"id":"protected-title","type":"string","maximumLength":64,"classification":"restricted"}
            ]}
          },
          "accessProfiles":{
            "public-reader": {"principalClaim":"sub","requiredScopes":["public.read"],"permissions":{"records":[{"recordType":"public-record","operations":["get"],"readableFields":["label","protected-link"], "rowBoundaries": "unrestricted"}]}},
            "protected-reader": {"principalClaim":"sub","requiredScopes":["protected.read"],"permissions":{"records":[{"recordType":"protected-record","operations":["get"],"readableFields":["protected-title"], "rowBoundaries": "unrestricted"}]}}
          }
        }"#,
    )
    .expect("classified project parses");

    let public = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("public publication context compiles");
    let operational_link = &public.entities()["public-record"].fields["protected-link"];
    assert!(matches!(
        &operational_link.field_type,
        FieldTypeSource::Reference { target, .. } if target == "protected-record"
    ));

    let manifest_bytes = &public
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("public Manifest exists")
        .bytes;
    let dcat_bytes = &public
        .artifacts()
        .get("generated/manifest/dcat.jsonld")
        .expect("public DCAT exists")
        .bytes;
    for bytes in [manifest_bytes, dcat_bytes] {
        let rendered = std::str::from_utf8(bytes).expect("generated metadata is UTF-8");
        for protected in [
            "protected-records",
            "Protected records title",
            "protected-record",
            "protected-link",
            "protected-api",
            "Protected API title",
            "protected.example.test",
            "protected-json",
            "Protected distribution title",
        ] {
            assert!(
                !rendered.contains(protected),
                "public metadata disclosed {protected}: {rendered}"
            );
        }
    }

    let manifest: MetadataManifest =
        serde_json::from_slice(manifest_bytes).expect("public Manifest parses");
    assert_eq!(
        manifest
            .datasets
            .iter()
            .map(|dataset| dataset.id.as_str())
            .collect::<Vec<_>>(),
        ["public-records"]
    );
    assert_eq!(manifest.data_services[0].id, "public-api");
    assert_eq!(
        manifest.data_services[0].serves_datasets,
        ["public-records"]
    );
    assert_eq!(manifest.public_services.len(), 2);
    for service in manifest.public_services {
        assert_eq!(service.produces, ["public-records"]);
        assert_eq!(service.data_services, ["public-api"]);
    }
    assert!(manifest.datasets[0].entities[0].relationships.is_empty());

    let projection = project
        .manifest_projection
        .as_mut()
        .expect("projection exists");
    projection.access_profile = "protected-reader".to_owned();
    projection.classification_ceiling = Classification::Restricted;
    let protected = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("authorized protected publication context compiles");
    let protected_manifest = protected
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("protected Manifest exists");
    let protected_rendered =
        std::str::from_utf8(&protected_manifest.bytes).expect("protected Manifest is UTF-8");
    for expected in [
        "protected-records",
        "Protected records title",
        "protected-record",
        "protected-api",
        "protected-json",
    ] {
        assert!(
            protected_rendered.contains(expected),
            "authorized metadata omitted {expected}: {protected_rendered}"
        );
    }
}

#[test]
fn projection_refuses_record_type_metadata_id_collisions() {
    let mut source = multi_dataset_value();
    source["manifestProjection"]["entities"] = json!([
        {"id": "person-record"},
        {"id": "person_record"}
    ]);
    let failure = parse_project_json(&serde_json::to_vec(&source).unwrap())
        .expect_err("lookalike Record type metadata ids are refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.manifest.record-type-id-collision"
                && diagnostic.path == "project.manifestProjection.entities[1].id"
        }),
        "{failure:?}"
    );
}

#[test]
fn projection_refuses_duplicate_record_type_metadata() {
    let mut project = multi_dataset_project();
    let metadata: ManifestProjectionEntitySource =
        serde_json::from_value(json!({"id": "person"})).expect("valid projection metadata");
    // This typed input bypasses the document reader's identifier collision check.
    project.manifest_projection.as_mut().unwrap().entities = vec![metadata.clone(), metadata];
    assert_compile_diagnostic(project, "breg.manifest-projection.record-type-duplicate");
}

#[test]
fn projection_refuses_record_types_in_an_unpublished_dataset() {
    let mut project = multi_dataset_project();
    project
        .manifest_projection
        .as_mut()
        .unwrap()
        .datasets
        .remove(0);
    assert_compile_diagnostic(
        project,
        "breg.manifest-projection.record-type-dataset-dangling",
    );
}

#[test]
fn projection_refuses_datasets_without_record_types() {
    let mut empty_dataset = multi_dataset_project();
    empty_dataset.entities[1].primary_dataset = "people".to_owned();
    assert_compile_diagnostic(
        empty_dataset,
        "breg.manifest-projection.dataset-record-types-empty",
    );
}

#[test]
fn plural_projection_refuses_duplicate_and_dangling_membership() {
    let mut missing_canonical_iri = multi_dataset_project();
    missing_canonical_iri.project.canonical_base_iri.clear();
    assert_compile_diagnostic(
        missing_canonical_iri,
        "breg.registry.canonical-base-iri-required",
    );

    let mut duplicate = multi_dataset_project();
    let repeated = duplicate.manifest_projection.as_ref().unwrap().datasets[0].clone();
    duplicate
        .manifest_projection
        .as_mut()
        .unwrap()
        .datasets
        .push(repeated);
    let failure = compile_project(&duplicate, &[], CompileProfile::Authoring)
        .expect_err("duplicate dataset fails");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.manifest-projection.dataset-duplicate"));

    let mut dangling = multi_dataset_project();
    dangling.entities[0].primary_dataset = "missing".to_owned();
    let failure = compile_project(&dangling, &[], CompileProfile::Authoring)
        .expect_err("dangling entity dataset fails");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.record-type.dataset-unknown"));

    let mut missing = multi_dataset_project();
    missing.entities[0].primary_dataset.clear();
    assert_compile_diagnostic(
        missing,
        "breg.manifest-projection.record-type-primary-dataset-required",
    );

    let mut duplicate_service = multi_dataset_project();
    let service = duplicate_service
        .manifest_projection
        .as_ref()
        .unwrap()
        .data_services[0]
        .clone();
    duplicate_service
        .manifest_projection
        .as_mut()
        .unwrap()
        .data_services
        .push(service);
    assert_compile_diagnostic(
        duplicate_service,
        "breg.manifest-projection.data-service-duplicate",
    );

    let mut dangling_service_dataset = multi_dataset_project();
    dangling_service_dataset
        .manifest_projection
        .as_mut()
        .unwrap()
        .data_services[0]
        .serves_datasets
        .push("missing".to_owned());
    assert_compile_diagnostic(
        dangling_service_dataset,
        "breg.manifest-projection.data-service-dataset-dangling",
    );

    let mut duplicate_distribution = multi_dataset_project();
    let distribution = duplicate_distribution
        .manifest_projection
        .as_ref()
        .unwrap()
        .distributions[0]
        .clone();
    duplicate_distribution
        .manifest_projection
        .as_mut()
        .unwrap()
        .distributions
        .push(distribution);
    assert_compile_diagnostic(
        duplicate_distribution,
        "breg.manifest-projection.distribution-duplicate",
    );

    let mut dangling_distribution_service = multi_dataset_project();
    dangling_distribution_service
        .manifest_projection
        .as_mut()
        .unwrap()
        .distributions[0]
        .access_service = Some("missing".to_owned());
    assert_compile_diagnostic(
        dangling_distribution_service,
        "breg.manifest-projection.distribution-access-service-dangling",
    );

    let mut unknown_effective_profile = multi_dataset_project();
    unknown_effective_profile
        .manifest_projection
        .as_mut()
        .unwrap()
        .datasets[1]
        .access_profile = Some("missing".to_owned());
    assert_compile_diagnostic(
        unknown_effective_profile,
        "breg.manifest-projection.dataset-access-profile-unknown",
    );
}

#[test]
fn deployment_refuses_a_reserved_canonical_base_iri_that_compilation_accepts() {
    for iri in [
        "https://invalid",
        "https://household-registry.example.invalid",
        "https://HOUSEHOLD-REGISTRY.EXAMPLE.INVALID",
        "https://household-registry.example.invalid./registry",
        "https://household-registry.example.invalid.?source=placeholder",
        "http://household-registry.example.invalid/",
    ] {
        let mut project = multi_dataset_project();
        project.project.canonical_base_iri = iri.to_owned();
        let diagnostics = deployment_diagnostics(&project);
        assert_eq!(diagnostics.len(), 1, "{iri}");
        assert_eq!(diagnostics[0].code, "breg.posture.placeholder-identity");
        assert_eq!(diagnostics[0].path, "/project/canonicalBaseIri");
        assert_eq!(
            diagnostics[0].message,
            "The package uses a reserved placeholder registry identity. Replace canonicalBaseIri and rebuild the package."
        );
        // Local development and schema tests compile the placeholder
        // unchanged; only deployment tooling refuses it.
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("authoring accepts the placeholder IRI");
        let production = compile_project(&project, &[], CompileProfile::Production)
            .expect_err("the shared fixture omits production package identity");
        assert!(production
            .diagnostics()
            .iter()
            .all(|diagnostic| diagnostic.code != "breg.posture.placeholder-identity"));
    }

    for iri in [
        "https://household-registry.example.invalid.example.org",
        "https://household-registry.exampleinvalid",
    ] {
        let mut project = multi_dataset_project();
        project.project.canonical_base_iri = iri.to_owned();
        assert!(deployment_diagnostics(&project).is_empty(), "{iri}");
    }
}

#[test]
fn missing_resource_identity_members_have_actionable_authoring_diagnostics() {
    let project = parse_project_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"missing-identity","version":"1","defaultLanguage":"en"},
          "recordTypes":{"record": {"route":"records","mutationMode":"create-only"}}
        }"#,
    )
    .expect("omissions reach the compiler diagnostic domain");
    let project = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("project identity members are required for compilation");
    let project_codes = project
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect::<BTreeSet<_>>();
    assert!(project_codes.contains(&(
        "breg.registry.canonical-base-iri-required",
        "project.project.canonicalBaseIri"
    )));
    assert!(project_codes.contains(&(
        "breg.manifest-projection.record-type-primary-dataset-required",
        "recordTypes[id=record].primaryDataset"
    )));

    let module = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"missing-membership","version":"1","recordTypes":{"record": {"route":"records","mutationMode":"create-only"}}}"#,
    )
    .expect("module omission reaches the compiler diagnostic domain");
    let project = parse_project_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"module-host","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://module-host.example.test"},
          "modules":{"missing-membership": {"version":"1"}}
        }"#,
    )
    .expect("module host parses");
    let module = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect_err("module entity membership is required for compilation");
    assert!(module.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "breg.manifest-projection.record-type-primary-dataset-required"
            && diagnostic.path == "recordTypes[id=record].primaryDataset"
    }));
}

fn assert_compile_diagnostic(project: registry_breg::contract::RegistryProject, code: &str) {
    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("invalid multi-dataset references fail compilation");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code),
        "expected {code}, got {:?}",
        failure.diagnostics()
    );
}

fn derived_sql_asset(path: &str, sql: &str) -> ModuleAssetSource {
    ModuleAssetSource {
        module: None,
        path: path.to_owned(),
        bytes: sql.as_bytes().to_vec(),
    }
}

#[test]
fn constraint_unions_refuse_at_the_member_inside_the_form() {
    let constraint = "project.recordTypes.record.constraints[0]";
    for (written, code, path) in [
        (
            r#"{"type":"compare","left":"left","operator":"less-than","right":"right","field":"left"}"#,
            "config.unknown-key",
            format!("{constraint}.field"),
        ),
        (
            r#"{"type":"compare","left":"left","right":"right"}"#,
            "config.missing-key",
            constraint.to_owned(),
        ),
        (
            r#"{"type":"unique","fields":["left"],"when":[{"type":"active-lifecycle","field":"left"}]}"#,
            "config.invalid-type",
            format!("{constraint}.when"),
        ),
        (
            r#"{"type":"unique","fields":["left"],"when":{"field":"left","sql":"x"}}"#,
            "config.unknown-key",
            format!("{constraint}.when.sql"),
        ),
        (
            r#"{"fields":["left"]}"#,
            "config.missing-key",
            constraint.to_owned(),
        ),
    ] {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"constraint-unions","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"record":{{"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
                "fields":[
                  {{"id":"left","type":"int64","classification":"internal"}},
                  {{"id":"right","type":"int64","classification":"internal"}}
                ],
                "constraints":[{written}]
              }}}}
            }}"#
        );
        let failure = parse_project_yaml(source.as_bytes())
            .expect_err("a malformed constraint is refused when the project is read");
        let refused = failure
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(refused, vec![(code, path.as_str())], "{failure:?}");
    }
}

const DERIVED_HOUSEHOLD_PROJECT: &[u8] = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"household-demo","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable",
        "fields":[
          {"id":"household-code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"administrative-area","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"local-household-number","type":"string","maximumLength":32,"required":true,"classification":"internal"}
        ],
        "derived":[{
          "id":"demographics","sql":"sql/household-demographics.sql","key":"id",
          "fields":[
            {"id":"child-count","type":"int64","classification":"restricted","label":"Child count","description":"Number of linked children."},
            {"id":"single-headed","type":"boolean","classification":"restricted"},
            {"id":"registry-derived-key-cardinality","type":"int64","classification":"restricted"}
          ]
        }],
        "lookups":[
          {"id":"by-local-reference","fields":["administrative-area","local-household-number"]}
        ],
        "readPaths":[{"id":"people","through":"group-membership","to":"person","route":"people"}]
      },"person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable",
        "fields":[
          {"id":"legal-name","type":"string","maximumLength":80,"classification":"internal"},
          {"id":"date-of-birth","type":"date","classification":"internal"}
        ]
      },"group-membership": {"primaryDataset":"test-dataset","route":"memberships","mutationMode":"mutable",
        "fields":[
          {"id":"household","type":"reference","target":"household","classification":"internal"},
          {"id":"person","type":"reference","target":"person","classification":"internal"}
        ]
      }},
      "accessProfiles":{"operator": {"default":true,"principalClaim":"sub","requiredScopes":"unrestricted","permissions":{"records":[{
          "recordType":"household","operations":["get","lookup","list"],
          "readableFields":["household-code","child-count","single-headed"],
          "filterableFields":["child-count","single-headed"],
          "sortableFields":["child-count"],
          "allowCount":true,
          "lookups":[{"selector":"by-local-reference","valueOrigin":"request"}],
          "readPaths":[{
            "path":"people",
            "readableFields":["legal-name","date-of-birth"],
            "filterableFields":["date-of-birth"],
            "sortableFields":["date-of-birth"],
            "allowCount":true
          }],
          "rowBoundaries": "unrestricted"
        },{
          "recordType":"group-membership","operations":["get"],
          "readableFields":["household","person"],"rowBoundaries":"unrestricted"
        },{
          "recordType":"person","operations":["get"],
          "readableFields":["legal-name"],"rowBoundaries":"unrestricted"
        }]}
      }}
    }"#;
const DERIVED_HOUSEHOLD_SQL: &str = "SELECT h.id AS id, count(p.id)::bigint AS child_count, false AS single_headed, 1::bigint AS registry_derived_key_cardinality FROM registry_source.household h LEFT JOIN registry_source.group_membership gm ON gm.household = h.id LEFT JOIN registry_source.person p ON p.id = gm.person GROUP BY h.id";

#[test]
fn a_module_ceiling_round_trips_and_selects_only_eligible_stored_fields() {
    let mut source: Value = serde_json::from_slice(DERIVED_HOUSEHOLD_PROJECT).unwrap();
    let mut derived = source["recordTypes"]["household"]
        .as_object_mut()
        .unwrap()
        .remove("derived")
        .unwrap();
    derived[0]["fields"][0]["classification"] = json!("internal");
    let ceiling = json!({"upToClassification": "internal"});
    let mut module_source = json!({
        "apiVersion": "id.registrystack.org/formats/breg/module/v1",
        "kind": "BRegModule",
        "id": "disclosure-extension",
        "version": "1",
        "extendRecordTypes": {"household": {
            "fields": [
                {"id": "extension-note", "type": "string", "maximumLength": 64, "classification": "internal"},
                {"id": "restricted-note", "type": "string", "maximumLength": 64, "classification": "restricted"}
            ],
            "derived": derived,
            "accessProfiles": {"module-reader": {
                "principalClaim": "registry_principal", "requiredScopes": ["module:read"],
                "operations": ["get", "list"], "rowBoundaries": "unrestricted",
                "readableFields": ceiling
            }}
        }}
    });
    let module = parse_module_json(&serde_json::to_vec(&module_source).unwrap()).unwrap();
    let mut round_trip: Value =
        serde_json::from_slice(&source_bytes::source_bytes(&module)).unwrap();
    round_trip["apiVersion"] = json!(MODULE_API_VERSION);
    round_trip["kind"] = json!(MODULE_KIND);
    assert_eq!(
        round_trip["extendRecordTypes"]["household"]["accessProfiles"]["module-reader"]
            ["readableFields"],
        ceiling,
    );
    let reread = parse_module_json(&serde_json::to_vec(&round_trip).unwrap()).unwrap();
    assert_eq!(reread, module);
    let assets = [ModuleAssetSource {
        module: Some("disclosure-extension".to_owned()),
        path: "sql/household-demographics.sql".to_owned(),
        bytes: DERIVED_HOUSEHOLD_SQL.as_bytes().to_vec(),
    }];
    let mut compile_module = |module| {
        let digest = registry_breg::compiler::module_digest_with_assets(&module, &assets);
        source["modules"] = json!({"disclosure-extension": {"version": "1", "digest": digest}});
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        compile_project_with_assets(&project, &[module], &assets, CompileProfile::Authoring)
            .expect("the module extension and its lock compile")
    };
    let compiled = compile_module(reread);
    module_source["extendRecordTypes"]["household"]["accessProfiles"]["module-reader"]
        ["readableFields"] = json!([
        "administrative-area",
        "extension-note",
        "household-code",
        "local-household-number"
    ]);
    let explicit =
        compile_module(parse_module_json(&serde_json::to_vec(&module_source).unwrap()).unwrap());
    assert_eq!(compiled.access(), explicit.access());
    assert_ne!(
        compiled.revision(),
        explicit.revision(),
        "the authored module lock changes"
    );
    assert_eq!(
        compiled
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
        explicit
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    );
    let household = &compiled.entities()["household"];
    assert!(household.fields.contains_key("restricted-note"));
    assert!(household.derived_fields.contains_key("child-count"));

    let openapi = &compiled
        .artifacts()
        .get("generated/openapi.json")
        .unwrap()
        .bytes;
    let openapi = parse_json_strict(openapi).unwrap();
    assert_eq!(
        openapi["paths"]["/v1/records/households"]["get"]["x-registry-queryProfiles"]
            ["module-reader"]["selectableProperties"],
        json!([
            "administrativeArea",
            "extensionNote",
            "householdCode",
            "localHouseholdNumber"
        ]),
    );
}

#[test]
fn derived_fields_selectors_and_read_paths_compile_to_route_specific_inventories() {
    let project = DERIVED_HOUSEHOLD_PROJECT;
    let sql = DERIVED_HOUSEHOLD_SQL;
    let compiled = compile_json_with_assets(
        project,
        vec![derived_sql_asset("sql/household-demographics.sql", sql)],
    )
    .expect("derived fields and relationship reads compile");

    let household = &compiled.entities()["household"];
    assert_eq!(
        household.derived_fields["child-count"]
            .display
            .label
            .as_deref(),
        Some("Child count")
    );
    let model = registry_breg::artifacts::inspect_registry(&compiled);
    let fields = model["recordTypes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["id"] == "household")
        .unwrap()["fields"]
        .as_array()
        .unwrap();
    let derived = fields
        .iter()
        .find(|field| field["id"] == "child-count")
        .unwrap();
    assert_eq!(derived["label"], "Child count");
    assert_eq!(derived["description"], "Number of linked children.");
    assert_eq!(
        household
            .stored_fields
            .iter()
            .map(|field| field.logical.id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "household-code",
            "administrative-area",
            "local-household-number"
        ],
        "stored field authoring order is preserved for DDL/query workers"
    );
    assert_eq!(household.canonical_id.id, "id");
    assert!(!household.fields.contains_key("id"));
    let person = &compiled.entities()["person"];
    let path_policy = compiled
        .ddl()
        .tables
        .iter()
        .find(|table| table.entity_id == "person")
        .into_iter()
        .flat_map(|table| &table.policies)
        .filter_map(|policy| policy.using_expression.as_deref())
        .find(|using| using.contains("registry.read_path_id"))
        .expect("target read-path RLS policy is compiled");
    assert!(path_policy.contains(&format!("\"{}\".\"record_id\"", person.physical_table)));
    let child_count = &household.derived_fields["child-count"].logical;
    assert_eq!(child_count.api_name, "childCount");
    assert_eq!(child_count.sql_name, "child_count");
    assert_eq!(
        household.derived_relations["demographics"].sql_bytes,
        sql.as_bytes()
    );
    let last_source_view = compiled
        .ddl()
        .statements
        .iter()
        .rposition(|statement| statement.id.ends_with(".source-view"))
        .expect("source views are generated");
    let first_derived_view = compiled
        .ddl()
        .statements
        .iter()
        .position(|statement| statement.id.contains(".derived."))
        .expect("derived view is generated");
    assert!(
        last_source_view < first_derived_view,
        "all source views must exist before cross-entity derived SQL is installed"
    );
    let derived_view = &compiled.ddl().statements[first_derived_view].sql;
    assert!(derived_view
        .contains("count(*) OVER (PARTITION BY canonical_derived.\"__registry$derived$key\")"));
    assert!(derived_view.contains("\"__registry$derived$cardinality\""));
    assert!(derived_view
        .contains("CASE WHEN \"registry_derived_key_cardinality\" IS NULL THEN NULL::bigint"));
    assert!(derived_view.contains(
        "derived field household.registry-derived-key-cardinality violates declared type"
    ));
    assert!(compiled
        .routes()
        .routes
        .iter()
        .any(|route| route.id == "records.household.lookup"
            && route.path == "/v1/records/households:lookup"));
    assert!(compiled
        .routes()
        .routes
        .iter()
        .any(|route| route.id == "records.household.path.people"
            && route.path == "/v1/records/households/{record_id}/people"));
    assert!(compiled
        .access()
        .entries
        .iter()
        .any(|entry| entry.route_id == "records.household.path.people"
            && entry.profile_ids.contains("operator")));
    let lookup = compiled
        .queries()
        .operations
        .iter()
        .find(|operation| operation.id == "records.household.operator.lookup")
        .expect("lookup selector operation is compiled");
    assert_eq!(
        lookup.selector_fields,
        vec!["administrative-area", "local-household-number"]
    );
    let path = compiled
        .queries()
        .operations
        .iter()
        .find(|operation| operation.id == "records.household.operator.path.people")
        .expect("read-path operation is compiled");
    assert_eq!(path.read_path.as_deref(), Some("people"));
    assert!(path.allow_count);
    assert!(path.processing_fields.contains(&"household".to_owned()));
    assert!(path.processing_fields.contains(&"person".to_owned()));

    let compile = |source: &Value| {
        compile_json_with_assets(
            &serde_json::to_vec(source).unwrap(),
            vec![derived_sql_asset("sql/household-demographics.sql", sql)],
        )
    };
    let mut source: Value = serde_json::from_slice(project).unwrap();
    source["recordTypes"]["household"]["derived"][0]["fields"][0]["classification"] =
        json!("internal");
    let grant = &mut source["accessProfiles"]["operator"]["permissions"]["records"][0];
    grant["readableFields"] = json!([
        "household-code",
        "administrative-area",
        "local-household-number"
    ]);
    grant["filterableFields"] = json!([]);
    grant["sortableFields"] = json!([]);
    let explicit = compile(&source).expect("the explicit stored fields compile");
    let grant = &mut source["accessProfiles"]["operator"]["permissions"]["records"][0];
    grant["readableFields"] = json!({"upToClassification": "internal"});
    grant["readPaths"][0]["readableFields"] = json!({"upToClassification": "internal"});
    let ceiling = compile(&source).expect("the classification ceiling compiles");
    assert_eq!(explicit.revision(), ceiling.revision());
    assert_eq!(explicit.artifacts(), ceiling.artifacts());
    assert!(!ceiling.entities()["household"].access_profiles["operator"]
        .readable_fields
        .contains("child-count"));
}

#[test]
fn read_path_processing_diagnostic_names_the_profile_path_and_field() {
    let failure = compile_json(
        br#"{"datasets":{"records": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"read-path-disclosure","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://read-paths.example.test"},
          "recordTypes":{
            "household": {"primaryDataset":"records","route":"households","mutationMode":"mutable",
             "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}],
             "readPaths":[{"id":"people","through":"membership","to":"person","route":"people"}]},
            "person": {"primaryDataset":"records","route":"people","mutationMode":"mutable",
             "fields":[
               {"id":"legal-name","type":"string","maximumLength":80,"classification":"internal"},
               {"id":"date-of-birth","type":"date","classification":"internal"}
             ]},
            "membership": {"primaryDataset":"records","route":"memberships","mutationMode":"mutable","fields":[]}
          },
          "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"household","operations":["get"],"readableFields":["code"],"rowBoundaries":"unrestricted",
              "readPaths":[{"path":"people","readableFields":["legal-name"],"filterableFields":["date-of-birth"]}]
            }]}
          }}
        }"#,
    )
    .expect_err("read-path processing cannot exceed its disclosure projection");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.code == "breg.access-profile.read-path-processing-wider-than-read"
        })
        .expect("read-path processing wider than disclosure is diagnosed");
    assert_eq!(
        diagnostic.path,
        "recordTypes[id=household].accessProfiles[id=reader].readPaths[path=people].filterableFields[field=date-of-birth]"
    );
    for identifier in ["reader", "people", "date-of-birth"] {
        assert!(diagnostic.message.contains(identifier), "{diagnostic:?}");
    }
}

#[test]
fn canonical_id_row_boundary_targets_the_physical_record_id_column() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"canonical-id-boundary","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable",
            "fields":[
              {"id":"household-code","type":"string","maximumLength":32,"classification":"internal"}
            ]
          }},
          "accessProfiles":{"viewer": {"principalClaim":"sub","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"household","operations":["get"],
              "readableFields":["household-code"],
              "rowBoundaries":[{"field":"id","claim":"household_id","operator":"equals"}]
            }]}
          }}
        }"#,
    )
    .expect("the canonical id is a valid governed row boundary");

    let policy = compiled
        .ddl()
        .tables
        .iter()
        .find(|table| table.entity_id == "household")
        .and_then(|table| {
            table
                .policies
                .iter()
                .find(|policy| policy.access_profile == "viewer")
        })
        .expect("viewer RLS policy is compiled");
    let expression = policy
        .using_expression
        .as_deref()
        .expect("viewer SELECT policy has a USING expression");
    assert!(expression.contains("\"record_id\" ="));
    assert!(
        !expression.contains("\"id\" ="),
        "logical aliases must not cross into physical table policies"
    );
}

#[test]
fn derived_sql_is_asset_backed_value_free_and_validates_output_aliases() {
    let project = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"derived-demo","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable",
        "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}],
        "derived":[{
          "id":"demographics","sql":"sql/demographics.sql","key":"id",
          "fields":[{"id":"child-count","type":"int64","classification":"internal"}]
        }]
      }}
    }"#;

    let missing = compile_json_with_assets(project, vec![])
        .expect_err("derived SQL must be supplied as an explicit asset");
    assert!(missing
        .diagnostics()
        .iter()
        .any(
            |diagnostic| diagnostic.code == "breg.derived.sql-asset-missing"
                && !diagnostic.message.contains("SELECT")
                && diagnostic.message.contains("move it to a module")
        ));

    let wrong_alias = compile_json_with_assets(
        project,
        vec![derived_sql_asset(
            "sql/demographics.sql",
            "SELECT h.id AS id, 0::bigint AS childCount FROM registry_source.household h",
        )],
    )
    .expect_err("SQL output aliases must use stable SQL field names");
    assert!(wrong_alias
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.derived.sql-invalid"
            && diagnostic.path == "recordTypes[household].derived[demographics].sql"
            && !diagnostic.message.contains("childCount")));

    let wildcard = compile_json_with_assets(
        project,
        vec![derived_sql_asset(
            "sql/demographics.sql",
            "SELECT * FROM registry_source.household",
        )],
    )
    .expect_err("derived SQL cannot use wildcard projection");
    assert!(wildcard
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.derived.sql-invalid"));

    compile_json_with_assets(
        project,
        vec![derived_sql_asset(
            "sql/demographics.sql",
            "WITH counts AS (SELECT h.id AS id, count(*) AS child_count FROM registry_source.household h GROUP BY h.id) SELECT c.id AS id, c.child_count AS child_count FROM counts c",
        )],
    )
    .expect("a bounded non-recursive CTE over registry_source is accepted");
}

#[test]
fn a_module_record_type_takes_its_title_from_a_text_field_it_has() {
    let refusals = |title: &str| {
        let module = |id: &str, member: &str, body: Value| {
            let mut source = json!({
                "apiVersion": MODULE_API_VERSION, "kind": MODULE_KIND, "id": id, "version": "1",
            });
            source[member] = body;
            parse_module_json(&serde_json::to_vec(&source).unwrap()).expect("module parses")
        };
        let text = |id: &str| {
            json!({"id": id, "type": "string", "maximumLength": 8,
                "classification": "internal"})
        };
        let count = json!({"id": "count", "type": "int64", "classification": "internal"});
        let modules = [
            module(
                "core",
                "recordTypes",
                json!({"visit": {"primaryDataset": "directory", "route": "visits",
                    "mutationMode": "mutable", "titleField": title,
                    "fields": [text("code"), count],
                    "derived": [{"id": "summary", "sql": "sql/summary.sql", "key": "id",
                        "fields": [text("computed")]}]}}),
            ),
            module(
                "extra",
                "extendRecordTypes",
                json!({"visit": {"fields": [text("added")]}}),
            ),
        ];
        let mut project = authored_display_project();
        for module in &modules {
            project.modules.push(ModuleLockSource {
                id: module.id.clone(),
                version: "1".to_owned(),
                digest: None,
            });
        }
        let assets = [ModuleAssetSource {
            module: Some("core".to_owned()),
            path: "sql/summary.sql".to_owned(),
            bytes: b"SELECT v.id AS id, v.code AS computed FROM registry_source.visit v".to_vec(),
        }];
        match compile_project_with_assets(&project, &modules, &assets, CompileProfile::Authoring) {
            Ok(_) => Vec::new(),
            Err(failure) => failure
                .diagnostics()
                .iter()
                .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
                .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
                .collect(),
        }
    };
    for title in ["code", "added", "computed"] {
        assert_eq!(refusals(title), [], "{title}");
    }
    for title in ["absent", "count"] {
        assert_eq!(
            refusals(title),
            [(
                "breg.record-type.title-field-invalid".to_owned(),
                "recordTypes[id=visit].titleField".to_owned()
            )],
            "{title}"
        );
    }
}

#[test]
fn module_digest_can_bind_explicit_sql_assets() {
    let module = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable","fields":[{"id":"code","type":"string","maximumLength":8,"classification":"internal"}]}}}"#,
    )
    .expect("module parses");
    let yaml_only = module_digest(&module);
    let with_asset = module_digest_with_assets(
        &module,
        &[ModuleAssetSource {
            module: Some("core".to_owned()),
            path: "sql/derived.sql".to_owned(),
            bytes: b"SELECT r.id AS id FROM registry_source.record r".to_vec(),
        }],
    );
    assert_ne!(yaml_only, with_asset);
    assert_eq!(yaml_only, module_digest_with_assets(&module, &[]));
    assert_eq!(
        yaml_only,
        module_digest_with_assets(
            &module,
            &[ModuleAssetSource {
                module: Some("another-module".to_owned()),
                path: "sql/derived.sql".to_owned(),
                bytes: b"SELECT 1".to_vec(),
            }],
        ),
        "assets owned by another module do not change this module's lock digest"
    );
}

#[test]
fn derived_field_display_only_changes_module_digest_when_authored() {
    let module = |display: Option<Value>| {
        let mut source = json!({
            "apiVersion": MODULE_API_VERSION,
            "kind": MODULE_KIND,
            "id": "core",
            "version": "1",
            "recordTypes": {"record": {
                "primaryDataset": "test-dataset",
                "route": "records",
                "mutationMode": "mutable",
                "fields": [{
                    "id": "code",
                    "type": "string",
                    "maximumLength": 8,
                    "classification": "internal"
                }],
                "derived": [{
                    "id": "summary",
                    "sql": "sql/summary.sql",
                    "key": "id",
                    "fields": [{
                        "id": "score",
                        "type": "int64",
                        "classification": "internal"
                    }]
                }]
            }}
        });
        if let Some(display) = display {
            source["recordTypes"]["record"]["derived"][0]["fields"][0]
                .as_object_mut()
                .unwrap()
                .extend(display.as_object().unwrap().clone());
        }
        parse_module_json(&serde_json::to_vec(&source).expect("module source serializes"))
            .expect("module parses")
    };

    let omitted = module(None);
    let empty = module(Some(json!({})));
    let authored = module(Some(json!({
        "label": "Eligibility score",
        "description": "Calculated eligibility points."
    })));
    let omitted_value = serde_json::to_value(&omitted).expect("module serializes");
    let authored_value = serde_json::to_value(&authored).expect("module serializes");

    assert!(
        omitted_value["recordTypes"]["record"]["derived"][0]["fields"][0]
            .get("label")
            .is_none()
    );
    assert_eq!(module_digest(&omitted), module_digest(&empty));
    assert_eq!(
        authored_value["recordTypes"]["record"]["derived"][0]["fields"][0]["label"],
        "Eligibility score"
    );
    assert_ne!(module_digest(&omitted), module_digest(&authored));
}

#[test]
fn batch_route_requires_explicit_bounds_and_compiles_bounded_openapi() {
    let source = |batch: &str, operations: &str| {
        format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"batch-contract","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"record":{{"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable"{batch},
                "fields":[
                  {{"id":"label","type":"string","maximumLength":32,"required":true,"classification":"internal"}},
                  {{"id":"read-only","type":"string","maximumLength":32,"classification":"internal"}}
                ]
              }}}},
              "accessProfiles":{{"writer":{{"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{{"records":[{{
                  "rowBoundaries": "unrestricted", "recordType":"record","operations":{operations},
                  "readableFields":["label","read-only"],"writableFields":["label"]
                }}]}}
              }}}}
            }}"#
        )
    };

    let missing = compile_json(source("", r#"["create","batch"]"#).as_bytes())
        .expect_err("Batch grants require explicit entity-local bounds");
    let missing = missing
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.record-type.batch-required")
        .expect("the missing Batch declaration has its own diagnostic");
    assert_eq!(missing.path, "recordTypes[id=record].batch");
    assert!(missing.message.contains("maximumItems from 1 to 100"));
    assert!(missing.message.contains("maximumBytes from 1 to 2097152"));

    for batch in [
        r#", "batch":{"maximumItems":0,"maximumBytes":1}"#,
        r#", "batch":{"maximumItems":101,"maximumBytes":1}"#,
        r#", "batch":{"maximumItems":1,"maximumBytes":0}"#,
        r#", "batch":{"maximumItems":1,"maximumBytes":2097153}"#,
    ] {
        let failure = parse_project_yaml(source(batch, r#"["create","batch"]"#).as_bytes())
            .expect_err("out-of-range Batch bounds are refused when the project is read");
        assert!(failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "config.out-of-range"));
    }

    let mut invalid = parse_project_json(
        source(
            r#", "batch":{"maximumItems":1,"maximumBytes":1}"#,
            r#"["create","batch"]"#,
        )
        .as_bytes(),
    )
    .expect("bounded Batch source parses");
    invalid.entities[0].batch = Some(BatchSource {
        maximum_items: 101,
        maximum_bytes: 2_097_153,
    });
    let invalid = compile_project(&invalid, &[], CompileProfile::Authoring)
        .expect_err("directly constructed Batch bounds are refused by the compiler");
    let invalid = invalid
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.record-type.batch-bounds-invalid")
        .expect("the invalid Batch bounds have their own diagnostic");
    assert_eq!(invalid.path, "recordTypes[id=record].batch");
    assert!(invalid
        .message
        .contains("maximumItems must be from 1 to 100"));
    assert!(invalid.message.contains("maximumBytes from 1 to 2097152"));

    let configured = compile_json(
        source(
            r#", "tombstone":true, "batch":{"maximumItems":37,"maximumBytes":65536}"#,
            r#"["create","get","patch","tombstone","batch"]"#,
        )
        .as_bytes(),
    )
    .expect("bounded Batch contract compiles");
    let batch_source = source(
        r#", "batch":{"maximumItems":37,"maximumBytes":65536}"#,
        r#"["create","get","patch","batch"]"#,
    );
    for (field, api_name) in [("label", r#", "apiName":"meta""#), ("page-info", "")] {
        let project = batch_source
            .replace(r#""id":"label""#, &format!(r#""id":"{field}"{api_name}"#))
            .replace(
                r#""readableFields":["label""#,
                &format!(r#""readableFields":["{field}""#),
            )
            .replace(
                r#""writableFields":["label""#,
                &format!(r#""writableFields":["{field}""#),
            );
        let refusal = compile_json(project.as_bytes())
            .expect_err("Batch authoring refuses reserved Record member names");
        assert!(
            refusal.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "breg.field.api-name-invalid"
                    && diagnostic.path == "recordTypes[id=record].fields[].apiName"
            }),
            "{field}{api_name}: {:?}",
            refusal.diagnostics()
        );
    }
    let renamed = batch_source
        .replace(r#""id":"label""#, r#""id":"meta","apiName":"details""#)
        .replace(
            r#""readableFields":["label""#,
            r#""readableFields":["meta""#,
        )
        .replace(
            r#""writableFields":["label""#,
            r#""writableFields":["meta""#,
        );
    let renamed = compile_json(renamed.as_bytes()).expect("a new API name keeps the logical field");
    assert!(renamed.entities()["record"]
        .stored_fields
        .iter()
        .any(|field| field.logical.id == "meta" && field.logical.api_name == "details"));
    let route = configured
        .routes()
        .routes
        .iter()
        .find(|route| route.operation == Operation::Batch)
        .expect("one Batch route is generated");
    assert_eq!(route.id, "records.record.batch");
    assert_eq!(route.path, "/v1/records/records:batch");
    let openapi = parse_json_strict(
        &configured
            .artifacts()
            .get("generated/openapi.json")
            .expect("OpenAPI is generated")
            .bytes,
    )
    .expect("OpenAPI is strict JSON");
    let batch_operation = &openapi["paths"]["/v1/records/records:batch"]["post"];
    assert_eq!(batch_operation["x-registry-maximumItems"], 37);
    assert_eq!(batch_operation["x-registry-maximumBytes"], 65536);
    let batch_request_schema =
        &batch_operation["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(batch_request_schema["properties"]["items"]["maxItems"], 37);
    let change_context = &batch_request_schema["properties"]["changeContext"];
    assert_eq!(change_context["additionalProperties"], false);
    assert_eq!(change_context["x-registry-maxCanonicalBytes"], 16 * 1024);
    assert_eq!(
        change_context["properties"]["kind"]["enum"],
        json!(["change", "correction"])
    );
    assert_eq!(
        change_context["properties"]["reasonCode"]["x-registry-maxBytes"],
        64
    );
    assert_eq!(change_context["properties"]["reasonCode"]["minLength"], 1);
    assert_eq!(
        change_context["properties"]["reasonText"]["x-registry-maxBytes"],
        4 * 1024
    );
    assert_eq!(
        change_context["properties"]["sourceReferences"]["maxItems"],
        16
    );
    assert_eq!(
        change_context["properties"]["sourceReferences"]["items"]["x-registry-maxBytes"],
        256
    );
    assert_eq!(
        change_context["allOf"][0]["then"]["required"],
        json!(["reasonCode"])
    );
    for item_schema in batch_request_schema["properties"]["items"]["items"]["oneOf"]
        .as_array()
        .expect("batch request item alternatives are rendered")
    {
        assert!(item_schema["properties"]
            .as_object()
            .expect("batch item properties render")
            .get("changeContext")
            .is_none());
    }
    let patch_item_schema = batch_request_schema["properties"]["items"]["items"]["oneOf"]
        .as_array()
        .expect("batch request item alternatives are rendered")
        .iter()
        .find(|schema| schema["properties"]["operation"]["const"] == json!("patch"))
        .expect("the Patch batch item schema renders");
    assert_eq!(
        patch_item_schema["required"],
        json!(["operation", "recordId", "ifMatch", "patch"])
    );
    assert!(patch_item_schema["properties"]
        .get("recordIdentifier")
        .is_none());
    let batch_patch = &patch_item_schema["properties"]["patch"];
    let direct_patch = &openapi["paths"]["/v1/records/records/{record_id}"]["patch"]["requestBody"]
        ["content"]["application/json-patch+json"]["schema"];
    assert_eq!(batch_patch, direct_patch);
    let branches = batch_patch["items"]["oneOf"]
        .as_array()
        .expect("patch branches");
    let paths = branches
        .iter()
        .map(|branch| {
            (
                branch["properties"]["op"]["const"].as_str().unwrap(),
                branch["properties"]["path"]["enum"].clone(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            ("add", json!(["/data/label"])),
            ("replace", json!(["/data/label"])),
            ("test", json!(["/data/label", "/data/readOnly"])),
        ]
    );
    let batch_response_schema =
        &batch_operation["responses"]["200"]["content"]["application/json"]["schema"];
    assert!(batch_response_schema["required"]
        .as_array()
        .expect("batch response required properties render")
        .contains(&json!("snapshot")));
    assert_eq!(
        batch_response_schema["properties"]["results"]["maxItems"],
        37
    );
    assert!(
        batch_response_schema["properties"]["results"]["items"]["properties"]
            .as_object()
            .expect("batch result properties render")
            .get("snapshot")
            .is_none()
    );
    let batch_result = &batch_response_schema["properties"]["results"]["items"];
    assert_eq!(
        batch_result["required"],
        json!(["operation", "record", "etag"])
    );
    let record = &batch_result["properties"]["record"];
    assert_eq!(
        record["required"],
        json!(["recordId", "revisionId", "domainData"])
    );
    assert_eq!(record["properties"]["revisionId"]["type"], "string");
    assert_eq!(
        record["properties"]["revisionId"]["pattern"],
        "^[1-9][0-9]*$"
    );
    for retired in [
        "id",
        "revision",
        "data",
        "recordId",
        "revisionIdentifier",
        "domainData",
    ] {
        assert!(batch_result["properties"].get(retired).is_none());
    }

    let create_response_schema = &openapi["paths"]["/v1/records/records"]["post"]["responses"]
        ["201"]["content"]["application/json"]["schema"];
    let get_response_schema = &openapi["paths"]["/v1/records/records/{record_id}"]["get"]
        ["responses"]["200"]["content"]["application/json"]["schema"];
    let patch_response_schema = &openapi["paths"]["/v1/records/records/{record_id}"]["patch"]
        ["responses"]["200"]["content"]["application/json"]["schema"];
    let tombstone_response_schema = &openapi["paths"]["/v1/records/records/{record_id}"]["delete"]
        ["responses"]["200"]["content"]["application/json"]["schema"];
    for schema in [
        create_response_schema,
        patch_response_schema,
        tombstone_response_schema,
    ] {
        let record = &schema["properties"]["data"];
        assert_eq!(
            record["required"],
            json!(["recordId", "revisionId", "domainData"])
        );
        assert!(record["properties"].get("snapshot").is_none());
    }
    let get_record = &get_response_schema["properties"]["data"];
    assert!(get_record["required"]
        .as_array()
        .expect("read response record properties render")
        .iter()
        .all(|property| property.as_str() != Some("snapshot")));
    assert!(get_record["properties"].get("snapshot").is_none());

    let configured_but_ungranted = compile_json(
        source(
            r#", "batch":{"maximumItems":10,"maximumBytes":4096}"#,
            r#"["create"]"#,
        )
        .as_bytes(),
    )
    .expect("unused valid bounds do not create authority");
    assert!(configured_but_ungranted
        .routes()
        .routes
        .iter()
        .all(|route| route.operation != Operation::Batch));

    let create_only = source(
        r#", "batch":{"maximumItems":10,"maximumBytes":4096}"#,
        r#"["create","batch"]"#,
    )
    .replace(
        r#""mutationMode":"mutable""#,
        r#""mutationMode":"create-only""#,
    );
    let create_only = compile_json(create_only.as_bytes())
        .expect("create-only entities may expose bounded batch create");
    assert!(create_only
        .routes()
        .routes
        .iter()
        .any(|route| route.operation == Operation::Batch));

    let create_only_patch = source(
        r#", "batch":{"maximumItems":10,"maximumBytes":4096}"#,
        r#"["create","patch","batch"]"#,
    )
    .replace(
        r#""mutationMode":"mutable""#,
        r#""mutationMode":"create-only""#,
    );
    let unavailable = compile_json(create_only_patch.as_bytes())
        .expect_err("create-only Batch profiles can never grant patch");
    assert!(unavailable
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.access-profile.operation-unavailable"));
}

#[test]
fn public_asset_fixture_compiles_to_coherent_deterministic_inventories() {
    let project = asset_project();
    let modules = asset_modules();
    let first = compile_project(&project, &modules, CompileProfile::Production)
        .expect("the closed asset fixture compiles in production mode");
    let second = compile_project(&project, &modules, CompileProfile::Production)
        .expect("the same source compiles twice");

    assert_eq!(first, second);
    assert_eq!(first.entities().len(), 4);
    assert!(first.ddl().requires_btree_gist);
    assert!(first.ddl().script().contains("EXCLUDE USING gist"));
    assert!(first.artifacts().get("generated/openapi.json").is_some());
    assert!(first
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .is_some());
    assert!(first
        .artifacts()
        .get("generated/schemas/asset-placement.schema.json")
        .is_some());

    let inspection_routes: Vec<_> = first
        .routes()
        .routes
        .iter()
        .filter(|route| route.entity_id == "inspection-event")
        .collect();
    assert!(inspection_routes
        .iter()
        .all(|route| !matches!(route.operation, Operation::Patch | Operation::Tombstone)));
    assert!(first
        .findings()
        .iter()
        .all(|d| d.code == "breg.access.profile-unrestricted-collection"));
}

#[test]
fn production_refuses_incomplete_authoring_closure() {
    let mut incomplete = asset_project();
    incomplete.package = None;
    incomplete.modules[0].digest = None;
    let failure = compile_project(&incomplete, &asset_modules(), CompileProfile::Production)
        .expect_err("the authoring fixture is not a production package");
    let codes: Vec<_> = failure
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect();
    assert!(codes.contains(&"breg.package.identity-required"));
    assert!(codes.contains(&"breg.module.lock-digest-required"));
    assert!(!codes.contains(&"manifest_projection.required"));

    let identity = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.package.identity-required")
        .expect("the missing package identity is reported");
    assert!(identity.message.contains("sourceRevision"), "{identity:?}");
    for retired in ["environment", "instanceId", "sequence"] {
        assert!(!identity.message.contains(retired), "{identity:?}");
    }

    let findings = compile_project(&incomplete, &asset_modules(), CompileProfile::Authoring)
        .expect("the authoring fixture still compiles for authoring")
        .findings()
        .to_vec();
    let missing = findings
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.package.identity-missing")
        .expect("the absent package identity is a finding under authoring");
    assert!(missing.message.contains("sourceRevision"), "{missing:?}");
    for retired in ["environment", "instanceId", "sequence"] {
        assert!(!missing.message.contains(retired), "{missing:?}");
    }
}

#[test]
fn registry_revision_is_a_function_of_the_compiled_model_only() {
    let compile = |project: &registry_breg::contract::RegistryProject| {
        compile_project(project, &asset_modules(), CompileProfile::Authoring)
            .expect("the acceptance project compiles")
    };
    let declared = asset_project();
    let mut relabelled = declared.clone();
    let identity = relabelled
        .package
        .as_mut()
        .expect("the acceptance project declares a package identity");
    identity.source_revision = "another-source-revision".to_owned();
    let mut undeclared = declared.clone();
    undeclared.package = None;

    let baseline = compile(&declared);
    for other in [compile(&relabelled), compile(&undeclared)] {
        assert_eq!(other.revision(), baseline.revision());
        assert_eq!(
            other
                .artifacts()
                .get("compiled/effective-model.json")
                .expect("effective model")
                .bytes,
            baseline
                .artifacts()
                .get("compiled/effective-model.json")
                .expect("effective model")
                .bytes
        );
    }
    let effective: Value = serde_json::from_slice(
        &baseline
            .artifacts()
            .get("compiled/effective-model.json")
            .expect("effective model")
            .bytes,
    )
    .expect("effective model is JSON");
    assert!(effective.get("package").is_none());
}

#[test]
fn deployment_identity_keys_in_the_project_are_refused_as_unknown_fields() {
    // The project is governed model bytes: a deployment-only value such as
    // the environment, the instance, or an activation sequence has no member
    // to land in, so the closed source shape refuses it without echoing it.
    for (key, value) in [
        ("environment", json!("deployment-environment-value")),
        ("instanceId", json!("deployment-instance-value")),
        ("sequence", json!(424242)),
    ] {
        let mut project = json!({
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "package":{"sourceRevision":"source"},
          "recordTypes":{}
        });
        project["package"][key] = value.clone();
        let bytes = serde_json::to_vec(&project).expect("project serializes");
        for (failure, code) in [
            (
                parse_project_json(&bytes).expect_err("a deployment key is refused"),
                "config.unknown-key",
            ),
            (
                parse_project_yaml(&bytes).expect_err("a deployment key is refused in YAML"),
                "config.unknown-key",
            ),
        ] {
            let [diagnostic] = failure.diagnostics() else {
                panic!("{key} is refused by one diagnostic: {failure:?}");
            };
            assert_eq!(diagnostic.code, code, "{diagnostic:?}");
            assert!(
                diagnostic
                    .message
                    .contains(&format!("unknown field `{key}`"))
                    || diagnostic
                        .message
                        .contains(&format!("`{key}` is not a member of this mapping")),
                "{}",
                diagnostic.message
            );
            let echoed = value.to_string();
            assert!(
                !diagnostic.message.contains(echoed.trim_matches('"')),
                "{}",
                diagnostic.message
            );
        }
    }
}

#[test]
fn singular_manifest_projection_keys_are_refused_as_unknown_fields() {
    // The projection publishes `datasets` and `dataServices`. A singular
    // `dataset` or `dataService` has no member to land in, so the closed
    // source shape refuses it like any other unknown key.
    for (key, value) in [
        ("dataset", json!({"title":"Dataset"})),
        (
            "dataService",
            json!({"id":"api","title":"API","endpointUrl":"https://registry.example.test"}),
        ),
    ] {
        let mut project = json!({"datasets":{"neutral": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "package":{"sourceRevision":"source"},
          "manifestProjection":{
            "accessProfile":"reader",
            "classificationCeiling":"public",
            "catalog":{"baseUrl":"https://registry.example.test","title":"Registry","publisher":{"id":"authority","name":"Authority"}},
            "authorities":[{"id":"authority","name":"Authority"}],
            "publicServices":[{"id":"service","title":"Service","competentAuthority":"authority"}],
            "datasets":[{"id":"neutral","title":"Dataset"}],
            "dataServices":[{"id":"api","title":"API","endpointUrl":"https://registry.example.test","servesDatasets":["neutral"]}]
          },
          "recordTypes":{}
        });
        parse_project_json(&serde_json::to_vec(&project).expect("project serializes"))
            .expect("the projection parses without a singular key");
        project["manifestProjection"][key] = value;
        let bytes = serde_json::to_vec(&project).expect("project serializes");
        for (failure, code) in [
            (
                parse_project_json(&bytes).expect_err("a singular projection key is refused"),
                "config.unknown-key",
            ),
            (
                parse_project_yaml(&bytes)
                    .expect_err("a singular projection key is refused in YAML"),
                "config.unknown-key",
            ),
        ] {
            let [diagnostic] = failure.diagnostics() else {
                panic!("{key} is refused by one diagnostic: {failure:?}");
            };
            assert_eq!(diagnostic.code, code, "{diagnostic:?}");
            assert!(
                diagnostic
                    .message
                    .contains(&format!("unknown field `{key}`"))
                    || diagnostic
                        .message
                        .contains(&format!("`{key}` is not a member of this mapping")),
                "{}",
                diagnostic.message
            );
        }
    }
}

#[test]
fn production_allows_missing_manifest_projection_and_emits_no_manifest_artifacts() {
    let compiled = compile_project(
        &parse_project_json(
            br#"{"datasets":{"test-dataset": {}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
              "package":{"sourceRevision":"source"},
              "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
                "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal","required":true}]
              }},
              "accessProfiles":{"reader": {
                "principalClaim":"principal",
                "requiredScopes":"unrestricted",
                "permissions":{"records":[{
                  "recordType":"record",
                  "operations":["get"],
                  "readableFields":["code"],
                  "rowBoundaries": "unrestricted"
                }]}
              }}
            }"#,
        )
        .expect("source parses"),
        &[],
        CompileProfile::Production,
    )
    .expect("production compilation does not require a manifest projection");

    assert!(compiled.manifest_projection().is_none());
    assert!(compiled
        .artifacts()
        .entries()
        .keys()
        .all(|path| !path.starts_with("generated/manifest/")));
    assert_eq!(
        compiled
            .findings()
            .iter()
            .map(|d| d.code.as_str())
            .collect::<Vec<_>>(),
        vec!["breg.access.profile-unrestricted-rows"]
    );
}

fn guardian_project() -> Value {
    serde_norway::from_str(include_str!(
        "../../../products/breg/examples/guardian-for-child/registry.yaml"
    ))
    .expect("guardian example is YAML")
}

fn mandate_project(source: &str) -> Value {
    let mut project = guardian_project();
    project["accessProfiles"]["document-store-mandates"] = json!({
        "actorKind": "service",
        "principalClaim": "sub",
        "requesterClients": ["documents-mandate-check"],
        "requiredScopes": ["registry:mandates:check"],
        "permissions": {"mandateChecks": [source]}
    });
    project
}

fn assert_mandate_refusal(project: &Value, code: &str, position: &str) {
    let failure = compile_json(&source_bytes::source_bytes(project))
        .expect_err("the compiler must refuse the mandate check");
    let errors: Vec<_> = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, code);
    let path = "project.accessProfiles[id=document-store-mandates].permissions.mandateChecks";
    assert_eq!(errors[0].path, format!("{path}{position}"));
}

#[test]
fn compile_refuses_mandate_checks_on_a_profile_that_is_not_a_service() {
    for kind in [Some("human"), Some("agent"), None] {
        let mut project = mandate_project("guardianship");
        project["accessProfiles"]["document-store-mandates"]["actorKind"] = json!(kind);
        assert_mandate_refusal(&project, "breg.access-profile.mandate-check-actor-kind", "");
    }
}

#[test]
fn compile_refuses_mandate_checks_naming_an_unknown_record_type() {
    let mut project = mandate_project("guardianship");
    project["accessProfiles"]["document-store-mandates"]["permissions"]["mandateChecks"] =
        json!(["missing", "guardianship"]);
    assert_mandate_refusal(
        &project,
        "breg.access-profile.permission-record-type-unknown",
        "[value=missing]",
    );
}

#[test]
fn compile_refuses_mandate_checks_naming_a_record_type_without_membership() {
    assert_mandate_refusal(
        &mandate_project("person"),
        "breg.access-profile.mandate-check-not-membership",
        "[value=person]",
    );
}

#[test]
fn compile_refuses_mandate_checks_on_a_source_whose_profiles_do_not_use_sub() {
    let mut project = mandate_project("guardianship");
    project["recordTypes"]["guardianship"]["membership"]["profiles"] =
        json!(["guardian", "registrar"]);
    project["accessProfiles"]["registrar"]["principalClaim"] = json!("principal");
    assert_mandate_refusal(
        &project,
        "breg.access-profile.mandate-check-principal-claim",
        "[value=guardianship]",
    );
}

fn assert_module_profile_requires_sub(mut project: Value, code: &str) {
    project["recordTypes"]["guardianship"]["membership"]["profiles"] =
        json!(["guardian", "observer"]);
    project["modules"] = json!({"observers": {"version": "1"}});
    let project = parse_project_json(&source_bytes::source_bytes(&project)).unwrap();
    let mut module = parse_module_json(
        br#"{
        "apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule",
        "id":"observers","version":"1",
        "extendRecordTypes":{"person":{"accessProfiles":{"observer":{
            "principalClaim":"principal","requiredScopes":["observe"],
            "operations":["get"],"readableFields":["full-name"],"rowBoundaries":"unrestricted"
        }}}}
    }"#,
    )
    .unwrap();
    let failure = compile_project(
        &project,
        std::slice::from_ref(&module),
        CompileProfile::Authoring,
    )
    .expect_err("the module profile does not use sub");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error && d.code == code),
        "wanted {code}: {failure:?}"
    );
    module.extend_entities[0].access_profiles[0].principal_claim = "sub".to_owned();
    compile_project(&project, &[module], CompileProfile::Authoring).expect("all profiles use sub");
}

#[test]
fn acting_for_grant_also_requires_sub_on_module_profiles() {
    let mut project = guardian_project();
    project.as_object_mut().unwrap().remove("actions");
    let guardian = &mut project["accessProfiles"]["guardian"];
    guardian["actorKind"] = json!("service");
    guardian["requesterClients"] = json!(["coordinator-permits"]);
    let mut grant = guardian["permissions"]["records"][0].take();
    grant["actingFor"] = json!({"sourceLabel":"permits-procedure"});
    guardian["permissions"] = json!({"records":[grant]});
    assert_module_profile_requires_sub(project, "breg.access-profile.acting-for-principal-claim");
}

#[test]
fn mandate_checks_also_require_sub_on_module_profiles() {
    assert_module_profile_requires_sub(
        mandate_project("guardianship"),
        "breg.access-profile.mandate-check-principal-claim",
    );
}

#[test]
fn compile_refuses_mandate_checks_when_the_profile_requires_an_access_reason() {
    let mut project = mandate_project("guardianship");
    project["accessProfiles"]["document-store-mandates"]["requireAccessReason"] = json!(true);
    assert_mandate_refusal(
        &project,
        "breg.access-profile.access-reason-operation-unsupported",
        "",
    );
}

#[test]
fn mandate_checks_change_the_revision_only_when_granted() {
    let mut project = mandate_project("guardianship");
    let granted = compile_json(&source_bytes::source_bytes(&project)).unwrap();
    project["accessProfiles"]["document-store-mandates"]["permissions"]["mandateChecks"] =
        json!([]);
    let empty = compile_json(&source_bytes::source_bytes(&project)).unwrap();
    project["accessProfiles"]["document-store-mandates"]["permissions"] = json!({});
    let omitted = compile_json(&source_bytes::source_bytes(&project)).unwrap();
    assert_ne!(granted.revision(), empty.revision());
    assert_eq!(empty.artifacts(), omitted.artifacts());
    assert_eq!(
        empty
            .artifacts()
            .get("generated/postgres/schema.sql")
            .unwrap()
            .sha256,
        "sha256:4d37976b560c6317b5bfc373ec0bfc3d087acd4e0975b3e39f0cc6bbd0a20a0b"
    );
    let previous = canonicalize_json(&json!({"entries": empty.access().entries})).unwrap();
    assert_eq!(
        empty.artifacts().get("compiled/access.json").unwrap().bytes,
        previous
    );
    let restored: registry_breg::model::CompiledAccessInventory =
        serde_json::from_slice(&previous).unwrap();
    assert_eq!(&restored, empty.access());
}

#[test]
fn mandate_probe_limits_the_stated_actor_and_party_to_one_current_row() {
    let project = mandate_project("guardianship");
    let compiled = compile_json(&source_bytes::source_bytes(&project)).unwrap();
    let source = &compiled.entities()["guardianship"];
    let column = |field: &str| format!("membership.\"{}\"", source.fields[field].physical_name);
    let sql = &compiled
        .ddl()
        .statements
        .iter()
        .find(|s| s.id.starts_with("registry_context.membership_mandate_"))
        .expect("one mandate probe")
        .sql;
    let until = column("valid-until");
    let from = column("valid-from");
    assert!(sql.contains("(text, uuid) RETURNS TABLE(record_id uuid, record_revision bigint, valid_until timestamptz) LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog"));
    assert!(sql.contains(&format!("SELECT membership.record_id, membership.record_revision, {until} FROM registry_data.\"{}\"", source.physical_table)));
    assert!(sql.contains(&format!("{} = $1", column("guardian-principal"))));
    assert!(sql.contains(&format!("{} = $2", column("person"))));
    assert!(!sql.contains("registry.principal"));
    assert!(!sql.contains("registry.acting_for"));
    assert!(sql.contains("membership.record_lifecycle = ''active''"));
    assert!(sql.contains(&format!("{} IS TRUE", column("active"))));
    assert!(sql.contains(&format!("({from} IS NULL OR {from} <= now())")));
    assert!(sql.contains(&format!("({until} IS NULL OR now() < {until})")));
    assert!(sql.contains(&format!(
        "ORDER BY {until} DESC NULLS FIRST, membership.record_id LIMIT 1"
    )));
    assert!(sql
        .contains("set_config(''registry.membership_probe'', COALESCE(prior_marker, ''''), true)"));
    assert!(sql.contains("EXCEPTION WHEN OTHERS THEN RAISE"));
}

#[test]
fn mandate_probe_is_shared_only_by_profiles_granted_its_source() {
    use registry_breg::generated_ddl::{DdlPolicyRole, PolicyCommand};

    let mut project = mandate_project("guardianship");
    project["recordTypes"]["guardianship"]["membership"]
        .as_object_mut()
        .unwrap()
        .remove("validity");
    project["recordTypes"]["other"] = project["recordTypes"]["guardianship"].clone();
    project["recordTypes"]["other"]["route"] = json!("others");
    project["accessProfiles"]["second-service"] =
        project["accessProfiles"]["document-store-mandates"].clone();
    let compiled = compile_json(&source_bytes::source_bytes(&project)).unwrap();
    let ddl = compiled.ddl();
    let mut functions = ddl
        .functions
        .iter()
        .filter(|f| f.name.starts_with("membership_mandate_"));
    let probe = functions.next().expect("a granted source has a probe");
    assert!(functions.next().is_none());
    assert!(probe.runtime_execute);
    assert_eq!(probe.arguments, "text, uuid");
    let sql = &ddl
        .statements
        .iter()
        .find(|s| s.id == probe.id)
        .unwrap()
        .sql;
    assert!(sql.contains("membership.record_revision, NULL::timestamptz FROM"));
    assert!(!sql.contains("now()"));
    assert!(sql.contains(&format!(
        "set_config(''registry.membership_probe'', ''{}'', true)",
        probe.name
    )));
    let table = ddl
        .tables
        .iter()
        .find(|t| t.entity_id == "guardianship")
        .unwrap();
    let policy = table
        .policies
        .iter()
        .find(|p| p.name == format!("registry_{}", probe.name))
        .unwrap();
    assert_eq!(policy.command, PolicyCommand::Select);
    assert_eq!(
        policy.applies_to,
        DdlPolicyRole::policy_roles([
            registry_breg::generated_ddl::PolicyRoleKey::record("document-store-mandates"),
            registry_breg::generated_ddl::PolicyRoleKey::record("second-service"),
        ])
    );
    let guard = format!("NULLIF(current_setting('registry.membership_probe', true), '') = '{}' AND NULLIF(current_setting('registry.access_profile', true), '') IN ('document-store-mandates', 'second-service')", probe.name);
    let using = policy.using_expression.as_ref().unwrap();
    assert!(using.contains(&guard));
    assert!(using.contains("record_lifecycle = 'active'"));
    assert!(using.contains(" IS TRUE"));
    assert!(!using.contains("registry.principal"));
    assert!(sql.contains(&guard.replace('\'', "''")));
    let parties = table
        .policies
        .iter()
        .find(|p| p.name.starts_with("registry_membership_parties_"))
        .unwrap();
    assert!(parties
        .using_expression
        .as_ref()
        .unwrap()
        .contains(" IN ('guardian')"));
}

#[cfg(feature = "runtime")]
#[test]
fn mandate_probe_follows_package_grant_addition_and_removal() {
    use registry_breg::package::{compiled_registry_change_set, CompiledRegistryMigrationBaseline};

    let mut project = mandate_project("guardianship");
    let granted = compile_json(&source_bytes::source_bytes(&project)).unwrap();
    project["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("document-store-mandates");
    let absent = compile_json(&source_bytes::source_bytes(&project)).unwrap();
    let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior", &granted);
    let restored = absent.with_migration_baseline_schema(&baseline);
    assert_eq!(restored.ddl(), granted.ddl());
    let plan = |a, b| {
        compiled_registry_change_set(a, b, "prior")
            .migration_plan
            .unwrap()
            .statements
    };
    assert!(plan(&granted, &granted).is_empty());
    assert!(plan(&restored, &granted).is_empty());
    assert!(plan(&absent, &granted).iter().any(|s| s
        .sql
        .starts_with("CREATE FUNCTION registry_context.\"membership_mandate_")));
    let removed = plan(&granted, &absent);
    assert!(removed.iter().any(|s| s
        .sql
        .starts_with("DROP FUNCTION IF EXISTS registry_context.\"membership_mandate_")
        && s.sql.ends_with("(text, uuid)")));
    assert!(removed
        .iter()
        .any(|s| s.kind == DdlStatementKind::Policy
            && s.sql.contains("registry_membership_mandate_")));
}

#[test]
fn mandate_checks_retain_service_authority_without_record_access() {
    let id = "document-store-mandates";
    let mut project = mandate_project("guardianship");
    project["accessProfiles"][id]["principalClaim"] = json!("service_id");
    project["accessProfiles"][id]["requiredScopes"] = json!(["mandates:verify"]);
    project["accessProfiles"][id]["requiredPurposes"] = json!(["delivery"]);
    project["recordTypes"]["guardianship"]["accessRequirements"] =
        json!({"requiredScopes": ["membership:use"]});
    for profile in ["guardian", "registrar"] {
        project["accessProfiles"][profile]["requiredScopes"]
            .as_array_mut()
            .unwrap()
            .push(json!("membership:use"));
    }
    let compiled = compile_json(&source_bytes::source_bytes(&project))
        .expect("a service needs only the mandate permission");
    let [grant] = compiled.access().mandate_checks.as_slice() else {
        panic!("one mandate permission");
    };
    assert_eq!(grant.sources, BTreeSet::from(["guardianship".to_owned()]));
    let profile = &grant.profile;
    assert_eq!(profile.id, id);
    assert_eq!(
        profile.actor_kind,
        Some(registry_breg::contract::ActorKindSource::Service)
    );
    assert_eq!(profile.principal_claim, "service_id");
    assert_eq!(
        profile.requester_clients,
        ["documents-mandate-check".to_owned()].into()
    );
    assert_eq!(
        profile.required_scopes,
        ["mandates:verify".to_owned()].into()
    );
    assert_eq!(profile.required_purposes, ["delivery".to_owned()].into());
    let authority = registry_breg::authority::authority_inventory(&compiled).unwrap();
    assert_eq!(
        authority.principal_claims,
        ["sub".to_owned(), "service_id".to_owned()].into()
    );
    assert_eq!(
        &authority.requester_clients,
        profile.requester_clients.as_set()
    );
    assert!(authority.purpose_required);
    assert!(authority.direct_claims.is_empty());
    assert!(profile.operations.is_empty());
    assert!(compiled
        .entities()
        .values()
        .all(|entity| !entity.access_profiles.contains_key(id)));
    assert!(compiled
        .access()
        .entries
        .iter()
        .all(|route| !route.profile_ids.contains(id)));
    let explain = serde_json::to_value(registry_breg::access::explain_access(&compiled)).unwrap();
    assert_eq!(
        explain["mandateChecks"],
        json!([{
            "profileId": id,
            "resources": ["guardianship"],
            "actorKind": "service",
            "requesterClients": ["documents-mandate-check"],
            "principalClaim": "service_id",
            "requiredScopes": ["mandates:verify"],
            "requiredPurposes": ["delivery"]
        }])
    );
    assert!(explain["routes"].get("mandateChecks").is_none());
}

#[test]
fn project_access_profiles_use_the_entity_access_vocabulary() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"profile-vocabulary","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"case-file": {"primaryDataset":"test-dataset","route":"case-files","mutationMode":"mutable",
            "fields":[
              {"id":"case-code","type":"string","maximumLength":32,"classification":"internal"},
              {"id":"status","type":"string","maximumLength":32,"classification":"internal"}
            ]
          }},
          "accessProfiles":{"operator": {
            "default":true,
            "principalClaim":"sub",
            "requiredScopes":["records.read"],
            "requiredPurposes":["case-management"],
            "permissions":{"records":[{
              "recordType":"case-file",
              "operations":["get","list"],
              "readableFields":["case-code","status"],
              "filterableFields":["status"],
              "allowCount":true,
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("canonical top-level profile source parses");

    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("canonical top-level profile source compiles");
    let profile = compiled
        .entities()
        .get("case-file")
        .and_then(|entity| entity.access_profiles.get("operator"))
        .expect("top-level profile is expanded onto its granted entity");

    assert_eq!(profile.principal_claim, "sub");
    assert_eq!(
        profile.required_scopes,
        ["records.read".to_owned()].into_iter().collect()
    );
    assert_eq!(
        profile.required_purposes,
        ["case-management".to_owned()].into_iter().collect()
    );
    assert_eq!(
        profile.operations,
        [Operation::Get, Operation::List].into_iter().collect()
    );
    assert!(profile.allow_count);
    assert!(compiled.access().entries.iter().any(|entry| {
        entry.entity_id == "case-file"
            && entry.operation == Operation::List
            && entry.profile_ids == ["operator".to_owned()].into_iter().collect()
            && entry.default_profile_id.as_deref() == Some("operator")
    }));
}

#[test]
fn root_project_entity_access_profiles_are_compile_time_errors() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"profile-vocabulary","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"case-file": {"primaryDataset":"test-dataset","route":"case-files","mutationMode":"mutable",
            "fields":[{"id":"case-code","type":"string","maximumLength":32,"classification":"internal"}],
            "accessProfiles":{"entity-local-reader": {
              "principalClaim":"sub",
              "operations":["get"],
              "readableFields":["case-code"],
              "requiredScopes":"unrestricted",
              "rowBoundaries": "unrestricted"
            }}
          }}
        }"#,
    )
    .expect("the shared parser still accepts the internal/module profile field");

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("root project entity-local profiles match the public schema refusal");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.code == "breg.access-profile.project-record-type-local-forbidden"
        })
        .expect("root entity-local profile refusal is reported");
    assert_eq!(diagnostic.path, "project.recordTypes[].accessProfiles");
}

#[test]
fn module_entity_access_profiles_remain_supported_for_module_composition() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"module-profile","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"case-file": {"primaryDataset":"test-dataset","route":"case-files","mutationMode":"mutable",
            "fields":[{"id":"case-code","type":"string","maximumLength":32,"classification":"internal"}]
          }},
          "modules":{"core": {"version":"1"}}
        }"#,
    )
    .expect("project parses");
    let module = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core",
          "version":"1",
          "recordTypes":{"module-record": {"primaryDataset":"test-dataset","route":"module-records","mutationMode":"mutable",
            "fields":[{"id":"case-code","type":"string","maximumLength":32,"classification":"internal"}],
            "accessProfiles":{"module-reader": {
              "principalClaim":"sub",
              "operations":["get"],
              "readableFields":["case-code"],
              "requiredScopes":"unrestricted",
              "rowBoundaries": "unrestricted"
            }}
          }},
          "extendRecordTypes":{"case-file": {
            "accessProfiles":{"extension-reader": {
              "principalClaim":"sub",
              "operations":["get"],
              "readableFields":["case-code"],
              "requiredScopes":"unrestricted",
              "rowBoundaries": "unrestricted"
            }}
          }}
        }"#,
    )
    .expect("module parses");

    let compiled = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect("module-local access profiles remain module composition input");
    assert!(compiled.entities()["module-record"]
        .access_profiles
        .contains_key("module-reader"));
    assert!(compiled.entities()["case-file"]
        .access_profiles
        .contains_key("extension-reader"));
}

#[test]
fn hook_projection_diagnostics_name_the_record_hook_field_and_module_extension() {
    let project = parse_project_json(
        br#"{"datasets":{"records": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"hook-paths","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://hook-paths.example.test"},
          "modules":{"events": {"version":"1"}},
          "recordTypes":{"entry": {"primaryDataset":"records","route":"entries","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}],
            "hooks":[
              {"id":"root-first","phase":"after","trigger":"created","projection":["code"],"handler":{"type":"url","destinationId":"events"}},
              {"id":"root-second","phase":"after","trigger":"created","projection":["no-such-field"],"handler":{"type":"url","destinationId":"events"}}
            ]
          }}
        }"#,
    )
    .expect("project parses");
    let module = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"events","version":"1",
          "extendRecordTypes":{"entry": {
            "hooks":[
              {"id":"module-first","phase":"after","trigger":"created","projection":["code"],"handler":{"type":"url","destinationId":"events"}},
              {"id":"module-second","phase":"after","trigger":"created","projection":["no-such-field"],"handler":{"type":"url","destinationId":"events"}}
            ]
          }}
        }"#,
    )
    .expect("module parses");

    let failure = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect_err("unknown projection fields are refused");
    let paths = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.event.projection-field-unknown")
        .map(|diagnostic| diagnostic.path.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        paths,
        BTreeSet::from([
            "modules[id=events].extendRecordTypes[recordType=entry].hooks[id=module-second].projection[field=no-such-field]",
            "recordTypes[id=entry].hooks[id=root-second].projection[field=no-such-field]",
        ])
    );
}

#[test]
fn module_extension_hook_diagnostics_keep_the_second_hook_and_member_paths() {
    let project = parse_project_json(
        br#"{"datasets":{"records": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"hook-member-paths","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://hook-member-paths.example.test"},
          "modules":{"events": {"version":"1"}},
          "recordTypes":{"entry": {"primaryDataset":"records","route":"entries","mutationMode":"create-only",
            "fields":[
              {"id":"code","type":"string","maximumLength":32,"classification":"internal"},
              {"id":"secret","type":"string","maximumLength":32,"classification":"restricted","encrypted":true}
            ]
          }}
        }"#,
    )
    .expect("project parses");
    let module = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"events","version":"1",
          "extendRecordTypes":{"entry": {
            "hooks":[
              {"id":"module-first","phase":"after","trigger":"created","projection":["code"],"handler":{"type":"url","destinationId":"events"}},
              {"id":"module-second","phase":"before","trigger":"patched","projection":[],
               "when":{"changed":["no-such-field"]},
               "handler":{"type":"rhai","script":"hooks/second.rhai","abi":"registry.hook-handler/v2"}},
              {"id":"module-third","phase":"after","trigger":"created","projection":["secret"],
               "handler":{"type":"url","destinationId":"Invalid Destination"}}
            ]
          }}
        }"#,
    )
    .expect("module parses");

    let failure = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect_err("invalid module extension hooks are refused");
    let path = |code: &str| {
        failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .unwrap_or_else(|| panic!("missing {code}: {failure:?}"))
            .path
            .as_str()
    };
    let second = "modules[id=events].extendRecordTypes[recordType=entry].hooks[id=module-second]";
    let third = "modules[id=events].extendRecordTypes[recordType=entry].hooks[id=module-third]";
    assert_eq!(
        path("breg.hook.phase-unsupported"),
        format!("{second}.phase")
    );
    assert_eq!(
        path("breg.event.projection-empty"),
        format!("{second}.projection")
    );
    assert_eq!(
        path("breg.event.trigger-unavailable"),
        format!("{second}.trigger")
    );
    assert_eq!(
        path("breg.event.when-field-unknown"),
        format!("{second}.when.changed[field=no-such-field]")
    );
    assert_eq!(
        path("breg.hook.handler-abi-unsupported"),
        format!("{second}.handler.abi")
    );
    assert_eq!(
        path("breg.event.projection-encrypted"),
        format!("{third}.projection[field=secret]")
    );
    assert_eq!(
        path("breg.event.hook-destination-invalid"),
        format!("{third}.handler.destinationId")
    );
}

#[test]
fn duplicate_hook_ids_do_not_claim_an_ambiguous_hook_selector() {
    let project = parse_project_json(
        br#"{"datasets":{"records": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"duplicate-hook-paths","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://duplicate-hook-paths.example.test"},
          "recordTypes":{"entry": {"primaryDataset":"records","route":"entries","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}],
            "hooks":[
              {"id":"duplicate","phase":"after","trigger":"created","projection":["code"],"handler":{"type":"url","destinationId":"events"}},
              {"id":"duplicate","phase":"before","trigger":"created","projection":["code"],"handler":{"type":"rhai","script":"hooks/duplicate.rhai"}}
            ]
          }}
        }"#,
    )
    .expect("project parses");

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("duplicate hook identifiers are refused");
    let path = |code: &str| {
        failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .unwrap_or_else(|| panic!("missing {code}: {failure:?}"))
            .path
            .as_str()
    };
    assert_eq!(
        path("breg.event.id-duplicate"),
        "recordTypes[id=entry].hooks[].id"
    );
    assert_eq!(
        path("breg.hook.phase-unsupported"),
        "recordTypes[id=entry].hooks[].phase"
    );
}

#[test]
fn directly_constructed_module_extension_display_text_keeps_authored_paths() {
    let project = parse_project_json(
        br#"{"datasets":{"records": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"extension-display","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "modules":{"core": {"version":"1"}},
          "recordTypes":{"entry": {"primaryDataset":"records","route":"entries","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}]
          }}
        }"#,
    )
    .expect("project parses");
    let mut module = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1",
          "recordTypes":{"module-entry": {"primaryDataset":"records","route":"module-entries","mutationMode":"mutable",
            "fields":[{"id":"module-code","type":"string","maximumLength":32,"classification":"internal"}]
          }},
          "extendRecordTypes":{"entry":{"fields":[{"id":"note","type":"text","maximumLength":128,"classification":"internal"},{"id":"first-note","type":"text","maximumLength":128,"classification":"internal"}],
            "derived":[{"id":"summary","sql":"sql/summary.sql","key":"id","fields":[{"id":"score","type":"int64","classification":"internal"}]}]
          }},
          "actions":{"create-module-entry": {
            "execution":{"mode":"immediate"},
            "inputs":[{"id":"module-code","type":"string","maximumLength":32,"classification":"internal"}],
            "plan":{"type":"fixed","effects":[{"id":"entry","target":{"recordType":"module-entry"},"operation":"create","set":{"module-code":{"fromInput":"module-code"}}}]}
          }}
        }"#,
    )
    .expect("module parses");
    module.entities[0].label = Some("reordered\u{202e}".to_owned());
    module.entities[0].fields[0].description = Some("reordered\u{202e}".to_owned());
    module.extend_entities[0].fields[0].label = Some("reordered\u{202e}".to_owned());
    module.extend_entities[0].derived[0].fields[0].description =
        Some("reordered\u{202e}".to_owned());
    module.actions[0].label = Some("reordered\u{202e}".to_owned());
    module.actions[0].inputs[0].description = Some("reordered\u{202e}".to_owned());

    let failure = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect_err("unsafe directly constructed extension display text is refused");
    let mut paths = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.display-text.invalid")
        .map(|diagnostic| diagnostic.path.as_str())
        .collect::<Vec<_>>();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            "modules[id=core].actions[id=create-module-entry].inputs[id=module-code].description",
            "modules[id=core].actions[id=create-module-entry].label",
            "modules[id=core].extendRecordTypes[recordType=entry].derived[id=summary].fields[id=score].description",
            "modules[id=core].extendRecordTypes[recordType=entry].fields[id=note].label",
            "modules[id=core].recordTypes[id=module-entry].fields[id=module-code].description",
            "modules[id=core].recordTypes[id=module-entry].label",
        ]
    );
}

#[test]
fn project_access_profiles_reject_the_legacy_purpose_vocabulary() {
    let failure = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"profile-vocabulary","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"case-file": {"primaryDataset":"test-dataset","route":"case-files","mutationMode":"mutable",
            "fields":[{"id":"case-code","type":"string","maximumLength":32,"classification":"internal"}]
          }},
          "accessProfiles":{"operator": {
            "principalClaim":"sub",
            "requiredScopes":"unrestricted",
            "purposes":["case-management"],
            "permissions":{"records":[{"recordType":"case-file","operations":["get"],"readableFields":["case-code"], "rowBoundaries": "unrestricted"}]}
          }}
        }"#,
    )
    .expect_err("legacy purposes key is no longer part of the authoring contract");

    let diagnostic = &failure.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.unknown-key");
    assert_eq!(diagnostic.path, "project.accessProfiles.operator.purposes");
}

/// The read-time refusals of one project whose only access profile holds the
/// written permissions.
fn permission_refusals(permissions: &str) -> Vec<(String, String)> {
    let source = format!(
        r#"{{"datasets":{{"test-dataset": {{}}}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{{"id":"profile-vocabulary","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
          "recordTypes":{{"case-file":{{"primaryDataset":"test-dataset","route":"case-files","mutationMode":"mutable",
            "fields":[{{"id":"case-code","type":"string","maximumLength":32,"classification":"internal"}}]
          }}}},
          "actions":{{"create-case-file":{{"execution":{{"mode":"immediate"}},
            "inputs":[{{"id":"case-code","type":"string","maximumLength":32,"classification":"internal"}}],
            "plan":{{"type":"fixed","effects":[{{"id":"case","target":{{"recordType":"case-file"}},"operation":"create","set":{{"case-code":{{"fromInput":"case-code"}}}}}}]}}
          }}}},
          "accessProfiles":{{"operator":{{
            "principalClaim":"sub",
            "requiredScopes":"unrestricted",
            "permissions":{permissions}
          }}}}
        }}"#
    );
    parse_project_yaml(source.as_bytes())
        .expect_err("the permissions are refused when the project is read")
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
        .collect()
}

fn unknown_keys(group: &str, members: &[&str]) -> Vec<(String, String)> {
    members
        .iter()
        .map(|member| {
            (
                "config.unknown-key".to_owned(),
                format!("project.accessProfiles.operator.permissions.{group}[0].{member}"),
            )
        })
        .collect()
}

#[test]
fn project_access_grants_reject_the_legacy_action_vocabulary() {
    let refused = permission_refusals(
        r#"{"records":[{"recordType":"case-file","actions":["get"],"readableFields":["case-code"], "rowBoundaries": "unrestricted"}]}"#,
    );
    assert!(
        refused.contains(&(
            "config.unknown-key".to_owned(),
            "project.accessProfiles.operator.permissions.records[0].actions".to_owned()
        )),
        "{refused:?}"
    );
}

#[test]
fn entity_access_grants_reject_action_target_and_result_fields() {
    for (extra, member) in [
        (
            r#","targets":[{"recordType":"case-file","rowBoundaries":"unrestricted"}]"#,
            "targets",
        ),
        (r#","results":["created"]"#, "results"),
    ] {
        let refused = permission_refusals(&format!(
            r#"{{"records":[{{
              "rowBoundaries": "unrestricted", "recordType":"case-file",
              "operations":["get"],
              "readableFields":["case-code"]{extra}
            }}]}}"#
        ));
        assert_eq!(refused, unknown_keys("records", &[member]));
    }
}

#[test]
fn project_access_grants_reject_mixed_entity_and_action_targets() {
    let mixed = r#"{
      "recordType":"case-file",
      "action":"create-case-file",
      "operations":["invoke"],
      "targets":[{"recordType":"case-file","rowBoundaries":"unrestricted"}],
      "rowBoundaries": "unrestricted"
    }"#;
    assert_eq!(
        permission_refusals(&format!(r#"{{"records":[{mixed}]}}"#)),
        unknown_keys("records", &["action", "targets"])
    );
    assert_eq!(
        permission_refusals(&format!(r#"{{"actions":[{mixed}]}}"#)),
        unknown_keys("actions", &["recordType", "rowBoundaries"])
    );
}

#[test]
fn manifest_projection_unknown_nested_keys_are_rejected_without_values() {
    let failure = parse_project_json(
        br#"{"datasets":{"neutral": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://registry.example.test"},
          "manifestProjection":{
            "accessProfile":"reader",
            "classificationCeiling":"internal",
            "catalog":{
              "baseUrl":"https://registry.example.test",
              "title":"Registry Catalog",
              "publisher":{"id":"publisher","name":"Publisher","privateKey":"do-not-echo"}
            },
            "authorities":[{"id":"publisher","name":"Publisher"}],
            "publicServices":[{"id":"registry-service","title":"Registry service","competentAuthority":"publisher"}],
            "datasets":[{"id":"neutral","title":"Registry Dataset"}],
            "dataServices":[{"id":"registry-api","title":"Registry API","endpointUrl":"https://registry.example.test","servesDatasets":["neutral"]}]
          }
        }"#,
    )
    .expect_err("unknown projection members are refused");

    assert_eq!(failure.diagnostics()[0].code, "config.unknown-key");
    assert_eq!(
        failure.diagnostics()[0].path,
        "project.manifestProjection.catalog.publisher.privateKey"
    );
    assert!(!serde_json::to_string(&failure)
        .expect("diagnostic serializes")
        .contains("do-not-echo"));
}

#[test]
fn manifest_projection_compiles_to_deterministic_valid_manifest_core() {
    let compiled = compile_project(&asset_project(), &[], CompileProfile::Authoring)
        .expect("asset fixture compiles");
    let artifact = compiled
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("Manifest projection is generated");
    let value = parse_json_strict(&artifact.bytes).expect("Manifest projection is strict JSON");
    assert_eq!(
        canonicalize_json(&value).expect("Manifest projection canonicalizes"),
        artifact.bytes
    );
    let manifest: MetadataManifest =
        serde_json::from_value(value).expect("generated Manifest source parses");
    let first = compile_manifest(&manifest).expect("generated Manifest compiles");
    let second = compile_manifest(&manifest).expect("generated Manifest compiles twice");
    assert_eq!(first, second);

    let dataset = first
        .dataset("asset-site-placement")
        .expect("stable dataset id is preserved");
    assert_eq!(dataset.access_rights, AccessRights::Restricted);
    assert_eq!(dataset.entities.len(), 4);
    assert!(dataset
        .entities
        .get("asset-placement")
        .expect("placement entity is projected")
        .relationships
        .iter()
        .any(|relationship| relationship.name == "asset" && relationship.target == "asset-item"));
}

/// Every project and module the product ships serializes, with its null
/// members left out, to source the reader reads back to the same value, so a
/// test may write a read project or module back as source.
#[test]
fn a_read_project_or_module_serializes_to_source_the_reader_reads_again() {
    let mut files = Vec::new();
    collect_project_and_module_files(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../products/breg"),
        &mut files,
    );
    for canonical in [
        "examples/minimal/registry.yaml",
        "acceptance/asset-site-placement/modules/asset-site-placement-core/module.yaml",
    ] {
        assert!(
            files.iter().any(|path| path.ends_with(canonical)),
            "the product ships its canonical project and module: {canonical}"
        );
    }
    for path in files {
        let bytes = fs::read(&path).expect("the shipped source file reads");
        let display = path.display();
        if path.ends_with("module.yaml") {
            // A file the reader refuses (a negative fixture) has nothing to
            // round-trip.
            let Ok(module) = parse_module_yaml(&bytes) else {
                continue;
            };
            // The read module does not keep the header its file opens with.
            let mut source: Value = serde_json::from_slice(&source_bytes::source_bytes(&module))
                .expect("the module source is JSON");
            source["apiVersion"] = json!(MODULE_API_VERSION);
            source["kind"] = json!(MODULE_KIND);
            let reread =
                parse_module_yaml(&serde_json::to_vec(&source).expect("the module source encodes"))
                    .unwrap_or_else(|failure| panic!("{display}: {:?}", failure.diagnostics()));
            assert_eq!(reread, module, "{display}");
        } else {
            let Ok(project) = parse_project_yaml(&bytes) else {
                continue;
            };
            let reread = parse_project_yaml(&source_bytes::source_bytes(&project))
                .unwrap_or_else(|failure| panic!("{display}: {:?}", failure.diagnostics()));
            assert_eq!(reread, project, "{display}");
        }
    }
}

fn collect_project_and_module_files(directory: &std::path::Path, files: &mut Vec<PathBuf>) {
    let mut entries = fs::read_dir(directory)
        .expect("the product directory reads")
        .map(|entry| entry.expect("the product entry reads").path())
        .collect::<Vec<_>>();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_project_and_module_files(&path, files);
        } else if path.ends_with("registry.yaml") || path.ends_with("module.yaml") {
            files.push(path);
        }
    }
}

#[test]
fn all_acceptance_fixtures_compile_manifest_projection_under_production() {
    for domain in [
        "asset-site-placement",
        "business-establishments",
        "facility",
        "inspection",
        "business",
    ] {
        let mut project = acceptance_project(domain);
        assert!(
            project.manifest_projection.is_some(),
            "{domain} declares explicit projection metadata"
        );
        project
            .package
            .get_or_insert_with(|| PackageIdentitySource {
                source_revision: "acceptance-fixture-source".to_owned(),
            });
        let mut modules = Vec::new();
        let mut assets = Vec::new();
        for lock in &mut project.modules {
            let module_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/breg/acceptance")
                .join(domain)
                .join("modules")
                .join(&lock.id);
            let module_path = module_root.join("module.yaml");
            let module = if module_path.is_file() {
                let bytes = fs::read(module_path).expect("locked acceptance module is readable");
                let module = parse_module_yaml(&bytes).expect("locked acceptance module parses");
                let mut module_assets = Vec::new();
                for derived in module
                    .entities
                    .iter()
                    .flat_map(|entity| &entity.derived)
                    .chain(
                        module
                            .extend_entities
                            .iter()
                            .flat_map(|extension| &extension.derived),
                    )
                {
                    module_assets.push(ModuleAssetSource {
                        module: Some(module.id.clone()),
                        path: derived.sql.clone(),
                        bytes: fs::read(module_root.join(&derived.sql))
                            .expect("locked derived SQL asset is readable"),
                    });
                }
                lock.digest = Some(module_digest_with_assets(&module, &module_assets));
                assets.extend(module_assets);
                module
            } else {
                let module = RegistryModule {
                    id: lock.id.clone(),
                    version: lock.version.clone(),
                    dependencies: Vec::new(),
                    functions: Vec::new(),
                    value_types: Default::default(),
                    row_boundary_sets: Default::default(),
                    entities: Vec::new(),
                    extend_entities: Vec::new(),
                    actions: Vec::new(),
                };
                lock.digest = Some(module_digest(&module));
                module
            };
            modules.push(module);
        }

        let compiled =
            compile_project_with_assets(&project, &modules, &assets, CompileProfile::Production)
                .unwrap_or_else(|failure| {
                    panic!("{domain} production compile failed: {failure:?}")
                });
        let artifact = compiled
            .artifacts()
            .get("generated/manifest/registry-manifest.json")
            .unwrap_or_else(|| panic!("{domain} Manifest projection is generated"));
        let manifest: MetadataManifest = serde_json::from_slice(&artifact.bytes)
            .unwrap_or_else(|error| panic!("{domain} Manifest projection parses: {error}"));
        let manifest = compile_manifest(&manifest)
            .unwrap_or_else(|error| panic!("{domain} Manifest projection compiles: {error:?}"));
        let dcat = compiled
            .artifacts()
            .get("generated/manifest/dcat.jsonld")
            .unwrap_or_else(|| panic!("{domain} DCAT projection is generated"));
        let dcat = parse_json_strict(&dcat.bytes)
            .unwrap_or_else(|error| panic!("{domain} DCAT projection parses: {error}"));

        if domain == "business-establishments" {
            let dataset = manifest
                .dataset("business-registry")
                .expect("configured dataset id is preserved");
            assert_eq!(
                dataset.entities["establishment"].concept_uri.as_deref(),
                Some("https://business-establishments.example.gov/model/establishment")
            );
            assert!(dataset.entities["operator-assignment"]
                .relationships
                .iter()
                .all(|relationship| relationship.name != "business"));
            assert!(manifest.dataset("registered-businesses").is_some());
            assert_eq!(manifest.data_services().count(), 1);
            assert_eq!(manifest.distributions().count(), 1);
            assert!(manifest
                .codelists()
                .any(|codelist| codelist.id == "establishment-role"));
            assert_eq!(
                dcat["dcat:service"][0]["dcat:endpointURL"],
                "https://business-establishments.example.gov/v1"
            );
        }
    }
}

#[test]
fn manifest_projection_filters_by_selected_profile_and_classification_ceiling() {
    let project = parse_project_json(
        br#"{"datasets":{"public-slice": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"public-slice","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://public-slice.example.test"},
          "manifestProjection":{
            "accessProfile":"operator",
            "classificationCeiling":"public",
            "catalog":{"baseUrl":"https://public-slice.example.test","title":"Public Slice","publisher":{"id":"publisher","name":"Publisher"}},
            "authorities":[{"id":"publisher","name":"Publisher"}],
            "publicServices":[{"id":"public-slice-service","title":"Public Slice","competentAuthority":"publisher"}],
            "datasets":[{"id":"public-slice","title":"Public Slice Dataset","status":"active"}],
            "dataServices":[{"id":"public-slice-api","title":"Public Slice API","endpointUrl":"https://public-slice.example.test/v1","servesDatasets":["public-slice"]}]
          },
          "recordTypes":{
            "visible-target": {"primaryDataset":"public-slice","route":"visible-targets","mutationMode":"create-only","classification":"public",
             "fields":[{"id":"label","type":"string","maximumLength":64,"classification":"public"}]},
            "hidden-target": {"primaryDataset":"public-slice","route":"hidden-targets","mutationMode":"create-only","classification":"restricted",
             "fields":[{"id":"label","type":"string","maximumLength":64,"classification":"restricted"}]},
            "link": {"primaryDataset":"public-slice","route":"links","mutationMode":"create-only","classification":"public",
             "fields":[
               {"id":"name","type":"string","maximumLength":64,"classification":"public"},
               {"id":"operator-note","type":"string","maximumLength":64,"classification":"internal"},
               {"id":"visible-ref","type":"reference","target":"visible-target","classification":"public"},
               {"id":"hidden-ref","type":"reference","target":"hidden-target","classification":"public"}
             ]}
          },
          "accessProfiles":{"operator": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
              "records":[
                {"recordType":"visible-target","operations":["get"],"readableFields":["label"], "rowBoundaries": "unrestricted"},
                {"recordType":"hidden-target","operations":["get"],"readableFields":["label"], "rowBoundaries": "unrestricted"},
                {"recordType":"link","operations":["get"],"readableFields":["name","operator-note","visible-ref","hidden-ref"], "rowBoundaries": "unrestricted"}
              ]
            }
          }}
        }"#,
    )
    .expect("project parses");
    let compiled =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    assert!(compiled
        .findings()
        .iter()
        .all(|finding| finding.code != "breg.manifest-projection.cross-dataset-reference-omitted"));
    let artifact = compiled
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("Manifest projection is generated");
    let manifest: MetadataManifest =
        serde_json::from_slice(&artifact.bytes).expect("generated Manifest projection parses");
    let projected = compile_manifest(&manifest).expect("generated Manifest projection compiles");
    let dataset = projected
        .dataset("public-slice")
        .expect("dataset id is stable");

    assert_eq!(dataset.access_rights, AccessRights::Restricted);
    assert!(dataset.entities.contains_key("visible-target"));
    assert!(dataset.entities.contains_key("link"));
    assert!(!dataset.entities.contains_key("hidden-target"));
    let link = dataset.entities.get("link").expect("link is visible");
    assert!(link.fields.contains_key("name"));
    assert_eq!(link.fields["name"].field_type, FieldType::String);
    assert!(!link.fields.contains_key("operator-note"));
    assert!(link
        .relationships
        .iter()
        .any(|relationship| relationship.name == "visible-ref"
            && relationship.target == "visible-target"));
    assert!(!link
        .relationships
        .iter()
        .any(|relationship| relationship.name == "hidden-ref"));
}

#[test]
fn manifest_projection_metadata_cannot_describe_hidden_entities_or_fields() {
    let project = parse_project_json(
        br#"{"datasets":{"public-slice": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"public-slice","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://public-slice.example.test"},
          "manifestProjection":{
            "accessProfile":"reader",
            "classificationCeiling":"restricted",
            "catalog":{"baseUrl":"https://public-slice.example.test","title":"Public Slice","publisher":{"id":"publisher","name":"Publisher"}},
            "authorities":[{"id":"publisher","name":"Publisher"}],
            "publicServices":[{"id":"public-slice-service","title":"Public Slice","competentAuthority":"publisher"}],
            "datasets":[{"id":"public-slice","title":"Public Slice Dataset"}],
            "dataServices":[{"id":"public-slice-api","title":"Public Slice API","endpointUrl":"https://public-slice.example.test/v1","servesDatasets":["public-slice"]}],
            "entities":[
              {"id":"record","fields":[
                {"id":"secret-note","concepts":["https://example.test/secret-note"]},
                {"id":"profile","concepts":["https://example.test/Profile"]}
              ]},
              {"id":"secret-record","conceptUri":"https://example.test/SecretRecord"}
            ]
          },
          "recordTypes":{
            "record": {"primaryDataset":"public-slice","route":"records","mutationMode":"create-only","classification":"public",
             "fields":[
               {"id":"name","type":"string","maximumLength":64,"classification":"public"},
               {"id":"secret-note","type":"string","maximumLength":64,"classification":"restricted"},
               {"id":"profile","type":"structured","maximumBytes":1024,"schema":{"type":"object","additionalProperties":false},"classification":"public"}
             ]},
            "secret-record": {"primaryDataset":"public-slice","route":"secret-records","mutationMode":"create-only","classification":"restricted",
             "fields":[{"id":"name","type":"string","maximumLength":64,"classification":"restricted"}]}
          },
          "accessProfiles":{
            "reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"record","operations":["get"],"readableFields":["name","profile"], "rowBoundaries": "unrestricted"}]}},
            "other-reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"secret-record","operations":["get"],"readableFields":["name"], "rowBoundaries": "unrestricted"}]}}
          }
        }"#,
    )
    .expect("project parses");
    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("metadata outside the projected disclosure slice is refused");
    let codes = failure
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect::<BTreeSet<_>>();

    assert!(codes.contains("breg.manifest-projection.field-not-visible"));
    assert!(codes.contains("breg.manifest-projection.field-not-representable"));
    assert!(codes.contains("breg.manifest-projection.record-type-not-visible"));
}

#[test]
fn manifest_projection_diagnostics_name_the_profile_and_identifier_rule() {
    let mut source: Value = serde_json::from_slice(MULTI_DATASET_PROJECT).unwrap();
    source["accessProfiles"]["reader"]["permissions"]["records"][0]["operations"] = json!(["get"]);
    source["accessProfiles"]["reader"]["permissions"]["records"][0]["readableFields"] = json!([]);
    source["manifestProjection"]["entities"] = json!([
        {
            "id": "person",
            "fields": [{"id": "name"}],
            "identifiers": [
                {"field": "missing", "kind": ""},
                {"field": "missing", "kind": "other"}
            ]
        }
    ]);
    source["manifestProjection"]["vocabularies"] = json!([{
        "id": "missing-vocabulary",
        "schemeIri": "https://registry.example.test/vocab/missing",
        "concepts": []
    }]);
    let failure = compile_json(&serde_json::to_vec(&source).unwrap())
        .expect_err("hidden projection members are refused");

    for (code, identifiers) in [
        (
            "breg.manifest-projection.field-not-visible",
            &["reader", "name", "not readable"][..],
        ),
        (
            "breg.manifest-projection.identifier-duplicate",
            &["person", "missing", "repeats"][..],
        ),
        (
            "breg.manifest-projection.identifier-field-not-visible",
            &["reader", "missing", "not a portable field"][..],
        ),
        (
            "breg.manifest-projection.identifier-kind-missing",
            &["missing", "no kind"][..],
        ),
        (
            "breg.manifest-projection.vocabulary-not-visible",
            &["reader", "missing-vocabulary", "not used"][..],
        ),
    ] {
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .unwrap_or_else(|| panic!("missing {code}: {failure:?}"));
        for identifier in identifiers {
            assert!(
                diagnostic.message.contains(identifier),
                "{code} does not name {identifier}: {}",
                diagnostic.message
            );
        }
    }
}

#[test]
fn an_early_compile_error_says_which_later_checks_did_not_run() {
    let project = parse_project_json(
        br#"{"datasets":{"records": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"staged-check","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://staged-check.example.test"},
          "manifestProjection":{
            "accessProfile":"reader",
            "classificationCeiling":"restricted",
            "catalog":{"baseUrl":"https://staged-check.example.test","title":"Staged check","publisher":{"id":"publisher","name":"Publisher"}},
            "authorities":[{"id":"publisher","name":"Publisher"}],
            "publicServices":[{"id":"staged-check-service","title":"Staged check","competentAuthority":"publisher"}],
            "datasets":[{"id":"records","title":"Records"}],
            "dataServices":[{"id":"registry-api","title":"Registry API","endpointUrl":"https://staged-check.example.test/v1","servesDatasets":["records"]}],
            "entities":[{"id":"record","fields":[{"id":"secret-note","concepts":["https://example.test/secret-note"]}]}]
          },
          "recordTypes":{"record": {"primaryDataset":"records","route":"records","mutationMode":"create-only","classification":"public",
            "fields":[
              {"id":"name","type":"string","maximumLength":64,"classification":"public"},
              {"id":"secret-note","type":"string","maximumLength":64,"classification":"restricted"}
            ]}},
          "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
            "recordType":"record","operations":["get","list"],"readableFields":["name"],"filterableFields":["secret-note"],"rowBoundaries":"unrestricted"
          }]}}}
        }"#,
    )
    .expect("project parses");

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("the access profile stops compilation before the Manifest projection stage");
    let processing = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.access-profile.processing-wider-than-read")
        .expect("processing wider than disclosure is diagnosed");
    assert_eq!(
        processing.path,
        "recordTypes[id=record].accessProfiles[id=reader].filterableFields[field=secret-note]"
    );
    assert!(processing.message.contains("reader"), "{processing:?}");
    assert!(processing.message.contains("secret-note"), "{processing:?}");
    let skipped = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.compile.later-checks-skipped")
        .expect("the failed stage says which later checks did not run");
    assert_eq!(DiagnosticSeverity::Finding, skipped.severity);
    assert!(skipped.message.contains("source validation"));
    assert!(skipped.message.contains("Manifest projection"));
}

/// A project whose `authorization-status` vocabulary is used by
/// `authorization.status` for every code but `revoked`, narrowed to one code
/// by `authorization-request.status`, which the compiler visits last, and used
/// in full only by `authorization.archived-status`, which sits above the
/// projection's classification ceiling.
fn narrowed_vocabulary_project(concepts: Value) -> registry_breg::contract::RegistryProject {
    let project = json!({"datasets":{"narrowed-codes": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"narrowed-codes","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://narrowed-codes.example.test"},
      "manifestProjection":{
        "accessProfile":"reader",
        "classificationCeiling":"public",
        "catalog":{"baseUrl":"https://narrowed-codes.example.test","title":"Narrowed Codes","publisher":{"id":"publisher","name":"Publisher"}},
        "authorities":[{"id":"publisher","name":"Publisher"}],
        "publicServices":[{"id":"narrowed-codes-service","title":"Narrowed Codes","competentAuthority":"publisher"}],
        "datasets":[{"id":"narrowed-codes","title":"Narrowed Codes Dataset"}],
        "dataServices":[{"id":"narrowed-codes-api","title":"Narrowed Codes API","endpointUrl":"https://narrowed-codes.example.test/v1","servesDatasets":["narrowed-codes"]}],
        "vocabularies":[{"id":"authorization-status","schemeIri":"https://narrowed-codes.example.test/vocab/authorization-status","concepts":concepts}]
      },
      "vocabularies":{"authorization-status": {"values":["pending","active","suspended","cancelled","revoked"]}},
      "recordTypes":{
        "authorization": {"primaryDataset":"narrowed-codes","route":"authorizations","mutationMode":"create-only","classification":"public",
         "fields":[
           {"id":"status","type":"vocabulary-code","vocabulary":"authorization-status","values":["pending","active","suspended","cancelled"],"classification":"public"},
           {"id":"archived-status","type":"vocabulary-code","vocabulary":"authorization-status","classification":"restricted"}
         ]},
        "authorization-request": {"primaryDataset":"narrowed-codes","route":"authorization-requests","mutationMode":"create-only","classification":"public",
         "fields":[{"id":"status","type":"vocabulary-code","vocabulary":"authorization-status","values":["pending"],"classification":"public"}]}
      },
      "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
          "records":[
            {"recordType":"authorization","operations":["get"],"readableFields":["status","archived-status"],"rowBoundaries":"unrestricted"},
            {"recordType":"authorization-request","operations":["get"],"readableFields":["status"],"rowBoundaries":"unrestricted"}
          ]
        }
      }}
    });
    parse_project_json(&serde_json::to_vec(&project).expect("project serializes"))
        .expect("project parses")
}

#[test]
fn manifest_projection_labels_every_code_a_visible_field_uses() {
    let compiled = compile_project(
        &narrowed_vocabulary_project(json!([
            {"code":"pending","label":{"en":"Pending"}},
            {"code":"active","label":{"en":"Active"}},
            {"code":"suspended","label":{"en":"Suspended"}},
            {"code":"cancelled","label":{"en":"Cancelled"}}
        ])),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap_or_else(|failure| {
        panic!(
            "a narrowed field does not hide the codes another field uses: {:?}",
            failure.diagnostics()
        )
    });
    let artifact = compiled
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("Manifest projection is generated");
    let manifest: MetadataManifest =
        serde_json::from_slice(&artifact.bytes).expect("generated Manifest projection parses");
    let projected = compile_manifest(&manifest).expect("generated Manifest projection compiles");
    let codelist = projected
        .codelist("authorization-status")
        .expect("the labelled vocabulary is projected as a codelist");
    let labelled = codelist
        .concepts
        .iter()
        .map(|concept| {
            (
                concept.code.as_str(),
                concept.label.as_ref().map(|label| label.text()),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        labelled,
        [
            ("pending", Some("Pending".to_owned())),
            ("active", Some("Active".to_owned())),
            ("suspended", Some("Suspended".to_owned())),
            ("cancelled", Some("Cancelled".to_owned())),
        ]
    );
}

#[test]
fn manifest_projection_refuses_a_label_for_a_declared_code_no_visible_field_uses() {
    let failure = compile_project(
        &narrowed_vocabulary_project(json!([
            {"code":"active","label":{"en":"Active"}},
            {"code":"revoked","label":{"en":"Revoked"}}
        ])),
        &[],
        CompileProfile::Authoring,
    )
    .expect_err("a label for a code only a hidden field uses is refused");
    let refused = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        refused,
        [(
            "breg.manifest-projection.vocabulary-concept-invalid",
            "project.manifestProjection.vocabularies[authorization-status].concepts[revoked]",
        )]
    );
}

#[test]
fn manifest_projection_codelists_carry_only_codes_the_publication_admits() {
    let project = json!({"datasets":{"protected-cases": {}, "public-cases": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"shared-codes","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://shared-codes.example.test"},
      "manifestProjection":{
        "accessProfile":"public-reader",
        "classificationCeiling":"public",
        "catalog":{"baseUrl":"https://shared-codes.example.test","title":"Shared Codes","publisher":{"id":"publisher","name":"Publisher"}},
        "authorities":[{"id":"publisher","name":"Publisher"}],
        "publicServices":[{"id":"shared-codes-service","title":"Shared Codes","competentAuthority":"publisher"}],
        "datasets":[
          {"id":"public-cases","title":"Public cases","accessProfile":"public-reader","classificationCeiling":"public"},
          {"id":"protected-cases","title":"Protected cases","accessProfile":"protected-reader","classificationCeiling":"restricted"}
        ],
        "dataServices":[
          {"id":"public-api","title":"Public API","endpointUrl":"https://shared-codes.example.test/public","servesDatasets":["public-cases"]},
          {"id":"protected-api","title":"Protected API","endpointUrl":"https://shared-codes.example.test/protected","servesDatasets":["protected-cases"]}
        ],
        "vocabularies":[{"id":"case-status","schemeIri":"https://shared-codes.example.test/vocab/case-status","concepts":[
          {"code":"open","label":{"en":"Open"}},
          {"code":"sealed-by-court","label":{"en":"Sealed by court order"}}
        ]}]
      },
      "vocabularies":{"case-status": {"values":["open","sealed-by-court"]}},
      "recordTypes":{
        "public-case": {"primaryDataset":"public-cases","route":"public-cases","mutationMode":"create-only","classification":"public",
         "fields":[{"id":"status","type":"vocabulary-code","vocabulary":"case-status","values":["open"],"classification":"public"}]},
        "protected-case": {"primaryDataset":"protected-cases","route":"protected-cases","mutationMode":"create-only","classification":"restricted",
         "fields":[{"id":"status","type":"vocabulary-code","vocabulary":"case-status","classification":"restricted"}]}
      },
      "accessProfiles":{
        "public-reader": {"principalClaim":"sub","requiredScopes":["public.read"],"permissions":{"records":[{"recordType":"public-case","operations":["get"],"readableFields":["status"],"rowBoundaries":"unrestricted"}]}},
        "protected-reader": {"principalClaim":"sub","requiredScopes":["protected.read"],"permissions":{"records":[{"recordType":"protected-case","operations":["get"],"readableFields":["status"],"rowBoundaries":"unrestricted"}]}}
      }
    });
    let project = parse_project_json(&serde_json::to_vec(&project).expect("project serializes"))
        .expect("project parses");
    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .unwrap_or_else(|failure| panic!("project compiles: {:?}", failure.diagnostics()));
    let manifest: MetadataManifest = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/manifest/registry-manifest.json")
            .expect("Manifest projection is generated")
            .bytes,
    )
    .expect("generated Manifest projection parses");
    let projected = compile_manifest(&manifest).expect("generated Manifest projection compiles");
    let codes = projected
        .codelist("case-status")
        .expect("the vocabulary a public field uses is projected as a codelist")
        .concepts
        .iter()
        .map(|concept| concept.code.as_str())
        .collect::<Vec<_>>();
    assert_eq!(codes, ["open"]);
    for path in [
        "generated/manifest/registry-manifest.json",
        "generated/manifest/dcat.jsonld",
    ] {
        let rendered = std::str::from_utf8(
            &compiled
                .artifacts()
                .get(path)
                .unwrap_or_else(|| panic!("{path} is generated"))
                .bytes,
        )
        .expect("generated metadata is UTF-8")
        .to_owned();
        for protected in ["sealed-by-court", "Sealed by court order"] {
            assert!(
                !rendered.contains(protected),
                "{path} disclosed {protected}, a code only a protected dataset admits: {rendered}"
            );
        }
    }
}

#[test]
fn manifest_projection_omits_physical_runtime_and_security_terms() {
    let compiled = compile_project(&asset_project(), &[], CompileProfile::Authoring)
        .expect("asset fixture compiles");
    let artifact = compiled
        .artifacts()
        .get("generated/manifest/registry-manifest.json")
        .expect("Manifest projection is generated");
    let rendered = std::str::from_utf8(&artifact.bytes).expect("Manifest is UTF-8");

    for forbidden in [
        "postgres",
        "physical",
        "runtime",
        "secret",
        "authorization",
        "migration",
        "revision",
        "rls",
    ] {
        assert!(!rendered.to_ascii_lowercase().contains(forbidden));
    }
}

#[test]
fn independent_additive_modules_are_order_independent() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"neutral-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "modules":{
            "core": {"version":"1"},
            "alpha": {"version":"1"},
            "beta": {"version":"1"}
          },
          "recordTypes":{"object": {"primaryDataset":"test-dataset","route":"objects","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"}]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],"permissions":{"records":[{
              "recordType":"object","operations":["create","get","list","patch"],
              "readableFields":["code"],"writableFields":["code"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("project parses");
    let alpha = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"alpha","version":"1","dependencies":["core"],
          "extendRecordTypes":{"object": {"fields":[
            {"id":"alpha-field","type":"boolean","classification":"internal"}
          ]}}
        }"#,
    )
    .expect("alpha module parses");
    let beta = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"beta","version":"1","dependencies":["core"],
          "extendRecordTypes":{"object": {"fields":[
            {"id":"beta-field","type":"int64","classification":"internal"}
          ]}}
        }"#,
    )
    .expect("beta module parses");

    let left = compile_project(
        &project,
        &[alpha.clone(), beta.clone()],
        CompileProfile::Authoring,
    )
    .expect("first order compiles");
    let right = compile_project(&project, &[beta, alpha], CompileProfile::Authoring)
        .expect("reverse order compiles");
    assert_eq!(left, right);
    assert_eq!(left.module_order(), ["core", "alpha", "beta"]);
}

#[test]
fn project_access_profile_required_scopes_compile_into_each_grant() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"scope-bound-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"}]
          }},
          "accessProfiles":{"operator": {"principalClaim":"registry_principal",
            "requiredScopes":["registry:record:operate"],
            "permissions":{"records":[{
              "recordType":"record","operations":["get"],"readableFields":["code"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("scope-bound project parses");

    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("scope-bound project compiles");
    let profile = compiled.entities()["record"]
        .access_profiles
        .get("operator")
        .expect("project profile is compiled onto the grant");
    assert_eq!(
        profile.required_scopes,
        ["registry:record:operate".to_owned()].into()
    );
}

#[test]
fn strict_parse_refuses_unknown_and_duplicate_members_without_echoing_values() {
    let unknown = parse_project_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test","secretField":"do-not-echo"}
        }"#,
    )
    .expect_err("unknown member is refused");
    assert_eq!(unknown.diagnostics()[0].code, "config.unknown-key");
    assert!(unknown.diagnostics()[0].path.starts_with("project.project"));
    let rendered = serde_json::to_string(&unknown).expect("diagnostic serializes");
    assert!(!rendered.contains("do-not-echo"));
    assert!(unknown.diagnostics()[0].path.ends_with("secretField"));

    let duplicate = parse_project_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "kind":"Other",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}
        }"#,
    )
    .expect_err("duplicate member is refused");
    assert_eq!(duplicate.diagnostics()[0].code, "breg.source.json-invalid");
    assert_eq!(duplicate.diagnostics()[0].path, "project");
}

#[test]
fn deferred_query_features_are_strictly_unknown_key_rejected() {
    for (key, member, canary) in [
        (
            "joins",
            r#""joins":[{"source":"join-source-canary"}]"#,
            "join-source-canary",
        ),
        (
            "transforms",
            r#""transforms":[{"source":"transform-source-canary"}]"#,
            "transform-source-canary",
        ),
        (
            "countSources",
            r#""countSources":[{"source":"count-source-canary"}]"#,
            "count-source-canary",
        ),
        (
            "namedQueries",
            r#""namedQueries":[{"source":"named-query-canary"}]"#,
            "named-query-canary",
        ),
        (
            "spatialPredicates",
            r#""spatialPredicates":[{"source":"spatial-predicate-canary"}]"#,
            "spatial-predicate-canary",
        ),
    ] {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"closed-query-grammar","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"record":{{"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
                {member}
              }}}}
            }}"#
        );
        let failure = parse_project_json(source.as_bytes())
            .expect_err("deferred query features remain outside the strict authoring grammar");
        assert_eq!(failure.diagnostics()[0].code, "config.unknown-key");
        assert!(failure.diagnostics()[0].path.ends_with(key));
        let rendered = format!(
            "{failure:?}\n{failure}\n{}",
            serde_json::to_string(&failure).expect("diagnostic serializes")
        );
        assert!(!rendered.contains(canary));
    }
}

#[test]
fn strict_yaml_parse_refuses_duplicate_members() {
    let failure = parse_project_yaml(
        br#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
kind: AnotherKind
project:
  id: neutral
  version: "1"
  defaultLanguage: en
"#,
    )
    .expect_err("duplicate YAML member is refused");
    assert_eq!(failure.diagnostics()[0].code, "yaml.duplicate-key");
    assert_eq!(failure.diagnostics()[0].path, "project.kind");
    assert!(failure.diagnostics()[0].message.contains("line 4"));
    assert!(!failure.diagnostics()[0].message.contains("AnotherKind"));
}

#[test]
fn an_authored_project_carrying_an_environment_expression_is_refused() {
    let failure = parse_project_yaml(
        br#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: neutral
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: ${AUTHORED_BASE_IRI}
recordTypes:
  case:
    title: "Case ${AUTHORED_TITLE:-default}"
"#,
    )
    .expect_err("an environment expression in an authored project is refused");
    // Every expression is refused where it is written, not only the first.
    assert_eq!(failure.diagnostics().len(), 2, "{failure:?}");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "project.project.canonicalBaseIri")
        .expect("the expression in the registry block is refused");
    assert_eq!(diagnostic.code, "config.substitution-not-allowed");
    assert_eq!(diagnostic.path, "project.project.canonicalBaseIri");
    assert!(diagnostic.message.contains("runtime.yaml"));
    assert!(!diagnostic.message.contains("AUTHORED_BASE_IRI"));

    let module = parse_module_yaml(
        br#"
apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
recordTypes:
  case:
    fields:
      - id: label
        description: ${AUTHORED_DESCRIPTION}
"#,
    )
    .expect_err("an environment expression in an authored module is refused");
    let diagnostic = &module.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.substitution-not-allowed");
    assert_eq!(
        diagnostic.path,
        "module.recordTypes.case.fields[0].description"
    );
}

#[test]
fn project_urls_and_module_digests_are_read_as_url_and_digest() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/asset-site-placement/registry.yaml");
    let fixture: Value =
        serde_norway::from_slice(&fs::read(path).expect("the fixture is readable"))
            .expect("the fixture is YAML");
    let distribution = |member: &str, written: &str| {
        let mut distribution = json!({"id": "bulk", "dataset": "asset-site-placement"});
        distribution[member] = json!(written);
        json!([distribution])
    };
    let cases: Vec<(&str, ProjectEdit)> = vec![
        (
            "project.manifestProjection.catalog.baseUrl",
            Box::new(|source| {
                source["manifestProjection"]["catalog"]["baseUrl"] =
                    json!("asset-site-placement.example.gov");
            }),
        ),
        (
            "project.manifestProjection.dataServices[0].endpointUrl",
            Box::new(|source| {
                source["manifestProjection"]["dataServices"][0]["endpointUrl"] = json!("");
            }),
        ),
        (
            "project.manifestProjection.distributions[0].accessUrl",
            Box::new(move |source| {
                source["manifestProjection"]["distributions"] =
                    distribution("accessUrl", "ftp://files.example.gov/bulk");
            }),
        ),
        (
            "project.manifestProjection.distributions[0].downloadUrl",
            Box::new(move |source| {
                source["manifestProjection"]["distributions"] =
                    distribution("downloadUrl", "https://user@files.example.gov/bulk.csv");
            }),
        ),
        (
            "project.modules.asset-site-placement-core.digest",
            Box::new(|source| {
                source["modules"]["asset-site-placement-core"]["digest"] = json!("sha256:MARKER");
            }),
        ),
        (
            "project.accessProfiles.asset-operator.taskGrant.sourceIssuer",
            Box::new(|source| {
                source["accessProfiles"]["asset-operator"]["taskGrant"] =
                    json!({"sourceIssuer": "urn:casework:issuer"});
            }),
        ),
    ];
    for (refused_at, mutate) in cases {
        let mut source = fixture.clone();
        mutate(&mut source);
        let failure = parse_project_yaml(
            serde_norway::to_string(&source)
                .expect("the project serializes")
                .as_bytes(),
        )
        .expect_err("a member that is not a URL or a digest is refused");
        let refused = failure
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            refused,
            vec![("config.invalid-value", refused_at)],
            "{failure:?}"
        );
        for written in ["MARKER", "files.example.gov", "casework:issuer"] {
            assert!(
                !failure.diagnostics()[0].message.contains(written),
                "{failure:?}"
            );
        }
    }
}

#[test]
fn integer_members_are_read_within_their_stated_bounds() {
    let fixture = |project: &str| -> Value {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance")
            .join(project)
            .join("registry.yaml");
        serde_norway::from_slice(&fs::read(path).expect("the fixture is readable"))
            .expect("the fixture is YAML")
    };
    let field = |written: Value| {
        move |source: &mut Value| {
            let mut field = json!({"id": "probe", "classification": "internal"});
            for (key, value) in written.as_object().expect("a field is a mapping") {
                field[key] = value.clone();
            }
            source["recordTypes"]["asset-item"]["fields"][0] = field;
        }
    };
    let set = |pointer: &'static str, written: Value| {
        move |source: &mut Value| {
            *source
                .pointer_mut(pointer)
                .expect("the fixture has the member") = written.clone();
        }
    };
    let cases: Vec<(&str, ProjectEdit, &str, &str)> = vec![
        (
            "asset-site-placement",
            Box::new(field(json!({"type": "string", "maximumLength": 0}))),
            "config.out-of-range",
            "project.recordTypes.asset-item.fields[0].maximumLength",
        ),
        (
            "asset-site-placement",
            Box::new(field(json!({"type": "text", "maximumLength": 10_000_001}))),
            "config.out-of-range",
            "project.recordTypes.asset-item.fields[0].maximumLength",
        ),
        (
            "asset-site-placement",
            Box::new(field(
                json!({"type": "string", "minimumLength": 1_000_001, "maximumLength": 64}),
            )),
            "config.out-of-range",
            "project.recordTypes.asset-item.fields[0].minimumLength",
        ),
        (
            "asset-site-placement",
            Box::new(field(json!({"type": "string", "maximumLength": 1_000_001}))),
            "config.invalid-value",
            "project.recordTypes.asset-item.fields[0]",
        ),
        (
            "asset-site-placement",
            Box::new(field(
                json!({"type": "decimal", "precision": 39, "scale": 0}),
            )),
            "config.out-of-range",
            "project.recordTypes.asset-item.fields[0].precision",
        ),
        (
            "asset-site-placement",
            Box::new(field(
                json!({"type": "decimal", "precision": 0, "scale": 0}),
            )),
            "config.invalid-value",
            "project.recordTypes.asset-item.fields[0]",
        ),
        (
            "asset-site-placement",
            Box::new(field(
                json!({"type": "decimal", "precision": 10, "scale": 39}),
            )),
            "config.out-of-range",
            "project.recordTypes.asset-item.fields[0].scale",
        ),
        (
            "asset-site-placement",
            Box::new(field(json!({"type": "crs84-point", "precision": 10}))),
            "config.invalid-value",
            "project.recordTypes.asset-item.fields[0]",
        ),
        (
            "asset-site-placement",
            Box::new(field(
                json!({"type": "structured", "maximumBytes": 1_048_577, "schema": {"type": "object"}}),
            )),
            "config.out-of-range",
            "project.recordTypes.asset-item.fields[0].maximumBytes",
        ),
        (
            "asset-site-placement",
            Box::new(set(
                "/recordTypes/asset-item/batch/maximumItems",
                json!(101),
            )),
            "config.out-of-range",
            "project.recordTypes.asset-item.batch.maximumItems",
        ),
        (
            "asset-site-placement",
            Box::new(set("/recordTypes/asset-item/batch/maximumItems", json!(0))),
            "config.out-of-range",
            "project.recordTypes.asset-item.batch.maximumItems",
        ),
        (
            "asset-site-placement",
            Box::new(set(
                "/recordTypes/asset-item/batch/maximumBytes",
                json!(2_097_153),
            )),
            "config.out-of-range",
            "project.recordTypes.asset-item.batch.maximumBytes",
        ),
        (
            "farmer-landholding-evidence",
            Box::new(set(
                "/actions/register-landholding/evidence/0/maximumObservationAgeSeconds",
                json!(301),
            )),
            "config.out-of-range",
            "project.actions.register-landholding.evidence[0].maximumObservationAgeSeconds",
        ),
        (
            "farmer-landholding-evidence",
            Box::new(set(
                "/actions/register-landholding/evidence/0/maximumObservationAgeSeconds",
                json!(0),
            )),
            "config.out-of-range",
            "project.actions.register-landholding.evidence[0].maximumObservationAgeSeconds",
        ),
        (
            "facility",
            Box::new(set(
                "/statisticalDatasets/monthly-discharge-reports/disclosure/minimumCount",
                json!(1),
            )),
            "config.out-of-range",
            "project.statisticalDatasets.monthly-discharge-reports.disclosure.minimumCount",
        ),
        (
            "facility",
            Box::new(set(
                "/statisticalDatasets/monthly-discharge-reports/disclosure/roundingBase",
                json!(9_007_199_254_740_992_u64),
            )),
            "config.out-of-range",
            "project.statisticalDatasets.monthly-discharge-reports.disclosure.roundingBase",
        ),
    ];
    for (project, mutate, code, path) in cases {
        let mut source = fixture(project);
        mutate(&mut source);
        let failure = parse_project_yaml(
            serde_norway::to_string(&source)
                .expect("the project serializes")
                .as_bytes(),
        )
        .expect_err("a value outside the stated bounds is refused");
        let refused = failure
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(refused, vec![(code, path)], "{failure:?}");
    }
}

#[test]
fn a_set_written_as_a_list_refuses_a_repeated_item_when_the_project_is_read() {
    let cases = [
        (
            "asset-site-placement",
            "/accessProfiles/asset-operator/permissions/records/0/operations",
            "project.accessProfiles.asset-operator.permissions.records[0].operations[5]",
        ),
        (
            "asset-site-placement",
            "/accessProfiles/asset-operator/permissions/records/0/readableFields",
            "project.accessProfiles.asset-operator.permissions.records[0].readableFields[3]",
        ),
        (
            "asset-site-placement",
            "/accessProfiles/asset-operator/requiredPurposes",
            "project.accessProfiles.asset-operator.requiredPurposes[1]",
        ),
        (
            "person-registration-rhai",
            "/recordTypes/person/hooks/0/projection",
            "project.recordTypes.person.hooks[0].projection[1]",
        ),
    ];
    for (project, pointer, path) in cases {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance")
            .join(project)
            .join("registry.yaml");
        let mut source: Value =
            serde_norway::from_slice(&fs::read(fixture).expect("the fixture is readable"))
                .expect("the fixture is YAML");
        let items = source
            .pointer_mut(pointer)
            .and_then(Value::as_array_mut)
            .expect("the fixture has the list");
        let repeated = items[0].clone();
        items.push(repeated);
        let failure = parse_project_yaml(
            serde_norway::to_string(&source)
                .expect("the project serializes")
                .as_bytes(),
        )
        .expect_err("a repeated item is refused rather than collapsed");
        let refused = failure
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            refused,
            vec![("config.duplicate-item", path)],
            "{failure:?}"
        );
    }
}

/// A module holding one entity whose access profile carries `member`.
fn module_with_profile_member(member: &str, value: Value) -> Vec<u8> {
    let mut profile = json!({
        "principalClaim": "registry_principal",
        "operations": ["get", "list", "revisions"], "revisionAccess": true,
        "readableFields": ["label"],
        "requiredScopes": "unrestricted", "rowBoundaries": "unrestricted"
    });
    profile[member] = value;
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule",
        "id": "memo-core", "version": "1",
        "recordTypes": {"memo": { "primaryDataset": "test-dataset", "route": "memos",
            "mutationMode": "mutable", "classification": "internal",
            "fields": [{"id": "label", "type": "string", "maximumLength": 32, "required": true, "classification": "internal"}],
            "accessProfiles": {"historian": profile}
        }}
    }))
    .expect("the module serializes")
}

fn refusals(failure: &CompileFailure) -> Vec<(&str, &str)> {
    failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect()
}

fn project_with_authored_index_fields(count: usize) -> Vec<u8> {
    let mut source: Value =
        serde_json::from_slice(MULTI_DATASET_PROJECT).expect("multi-dataset source is JSON");
    let ids = (0..count)
        .map(|index| format!("key-{index}"))
        .collect::<Vec<_>>();
    let person = &mut source["recordTypes"]["person"];
    person["fields"]
        .as_array_mut()
        .expect("the entity declares fields")
        .extend(ids.iter().map(|id| {
            json!({"id": id, "type": "string", "maximumLength": 8, "classification": "restricted"})
        }));
    person["indexes"] = json!([{"id": "wide", "fields": ids}]);
    serde_json::to_vec(&source).expect("project source serializes")
}

#[test]
fn an_authored_index_declares_at_most_31_fields() {
    let widest = compile_json(&project_with_authored_index_fields(31))
        .expect("31 fields leave the last index key column to the record identifier");
    let statement = widest
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == "entity.person.index.wide")
        .expect("the authored index compiles to a statement");
    let (_, columns) = statement
        .sql
        .split_once(" (")
        .expect("the index statement lists its key columns");
    assert_eq!(columns.split(", ").count(), 32);
    assert!(columns.ends_with(", record_id)"));

    let failure = compile_json(&project_with_authored_index_fields(32))
        .expect_err("a 32-field index leaves no key column for the record identifier");
    assert_eq!(
        refusals(&failure),
        vec![(
            "breg.index.fields-too-many",
            "recordTypes[id=person].indexes[id=wide].fields"
        )]
    );
    assert_eq!(
        failure.diagnostics()[0].message,
        "an index may declare at most 31 fields; the record identifier takes the last of the 32 key columns PostgreSQL allows in an index"
    );
}

#[test]
fn provenance_fields_are_read_as_a_set_in_a_project_and_a_module() {
    parse_module_yaml(&module_with_profile_member(
        "provenanceFields",
        json!(["sourceReferences", "kind"]),
    ))
    .expect("distinct provenance fields are read in the order written");
    let failure = parse_module_yaml(&module_with_profile_member(
        "provenanceFields",
        json!(["kind", "reasonCode", "kind"]),
    ))
    .expect_err("a repeated provenance field is refused rather than collapsed");
    assert_eq!(
        refusals(&failure),
        vec![(
            "config.duplicate-item",
            "module.recordTypes.memo.accessProfiles.historian.provenanceFields[2]"
        )],
        "{failure:?}"
    );

    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/asset-site-placement/registry.yaml");
    let mut source: Value =
        serde_norway::from_slice(&fs::read(fixture).expect("the fixture is readable"))
            .expect("the fixture is YAML");
    source["accessProfiles"]["asset-operator"]["permissions"]["records"][0]["provenanceFields"] =
        json!(["reasonText", "reasonText"]);
    let failure = parse_project_yaml(
        serde_norway::to_string(&source)
            .expect("the project serializes")
            .as_bytes(),
    )
    .expect_err("a repeated provenance field is refused rather than collapsed");
    assert_eq!(
        refusals(&failure),
        vec![(
            "config.duplicate-item",
            "project.accessProfiles.asset-operator.permissions.records[0].provenanceFields[1]"
        )],
        "{failure:?}"
    );
}

#[test]
fn a_module_profile_task_grant_issuer_is_read_as_a_url() {
    let failure = parse_module_yaml(&module_with_profile_member(
        "taskGrant",
        json!({"sourceIssuer": "urn:casework:issuer", "permissions": []}),
    ))
    .expect_err("an issuer that is not a URL is refused when the module is read");
    assert_eq!(
        refusals(&failure),
        vec![(
            "config.invalid-value",
            "module.recordTypes.memo.accessProfiles.historian.taskGrant.sourceIssuer"
        )],
        "{failure:?}"
    );
    assert!(
        !failure.diagnostics()[0].message.contains("casework:issuer"),
        "{failure:?}"
    );
}

#[test]
fn a_repeated_entity_id_is_refused_at_the_repeating_key_when_the_file_is_read() {
    let record = "    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    fields:
      - id: label
        type: string
        maximumLength: 32
        classification: internal
";
    let refused = |failure: &CompileFailure| {
        failure
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect::<Vec<_>>()
    };

    let project = format!(
        "apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: neutral
  version: '1'
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
datasets:
  test-dataset: {{}}
recordTypes:
  case:
{record}  case:
{record}"
    );
    let failure = parse_project_yaml(project.as_bytes())
        .expect_err("a project that names one entity twice is refused when read");
    assert_eq!(
        refused(&failure),
        vec![(
            "yaml.duplicate-key".to_owned(),
            "project.recordTypes.case".to_owned()
        )],
        "{failure:?}"
    );

    let module = format!(
        "apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: '1'
recordTypes:
  case:
{record}  case:
{record}"
    );
    let failure = parse_module_yaml(module.as_bytes())
        .expect_err("a module that names one entity twice is refused when read");
    assert_eq!(
        refused(&failure),
        vec![(
            "yaml.duplicate-key".to_owned(),
            "module.recordTypes.case".to_owned()
        )],
        "{failure:?}"
    );
}

#[test]
fn an_entity_two_files_contribute_is_refused_by_the_compiler() {
    let mut project = acceptance_project("inspection");
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/inspection/modules")
        .join("inspection-core/module.yaml");
    let module = parse_module_yaml(&fs::read(path).expect("the module is readable"))
        .expect("the module follows the authoring contract");
    project.entities.push(module.entities[0].clone());

    let failure = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect_err("one entity contributed by the project and by a module is refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.record-type.id-duplicate"),
        "{:?}",
        failure.diagnostics()
    );
}

#[test]
fn source_parse_diagnostics_name_the_member_the_alternatives_and_the_location() {
    let unknown_yaml_member = parse_project_yaml(
        br#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: neutral
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
  secretField: do-not-echo
"#,
    )
    .expect_err("an unknown YAML member is refused");
    let diagnostic = &unknown_yaml_member.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.unknown-key");
    assert_eq!(diagnostic.path, "project.project.secretField");
    assert!(diagnostic
        .message
        .contains("`secretField` is not a member of this mapping"));
    assert!(diagnostic.message.contains("the accepted keys are"));
    assert!(diagnostic.message.contains("canonicalBaseIri"));
    assert!(diagnostic.message.contains("line 9"));
    assert!(!diagnostic.message.contains("do-not-echo"));

    let missing_yaml_member = parse_project_yaml(
        br#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: neutral
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
"#,
    )
    .expect_err("a missing YAML member is refused");
    assert_eq!(
        missing_yaml_member.diagnostics()[0].code,
        "config.missing-key"
    );
    assert!(missing_yaml_member.diagnostics()[0]
        .message
        .contains("`version`"));

    let wrong_yaml_type = parse_project_yaml(
        br#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: neutral
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes: do-not-echo
"#,
    )
    .expect_err("a wrongly typed YAML member is refused");
    let diagnostic = &wrong_yaml_type.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.invalid-type");
    assert_eq!(diagnostic.path, "project.recordTypes");
    assert!(diagnostic.message.contains("expected a mapping"));
    assert!(!diagnostic.message.contains("do-not-echo"));

    let unknown_enum_value = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"append_only"}}
        }"#,
    )
    .expect_err("an unknown enum value is refused");
    let diagnostic = &unknown_enum_value.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.unknown-variant");
    assert_eq!(diagnostic.path, "project.recordTypes.record.mutationMode");
    assert!(!diagnostic.message.contains("append_only"));
    assert!(diagnostic.message.contains("create-only"));

    let malformed_json =
        parse_project_json(b"{\"apiVersion\":}").expect_err("malformed JSON is refused");
    let diagnostic = &malformed_json.diagnostics()[0];
    assert_eq!(diagnostic.code, "breg.source.json-invalid");
    assert_eq!(diagnostic.path, "project");
    assert!(diagnostic.message.contains("line 1"));
}

#[test]
fn generic_decimal_crs84_point_and_structured_fields_compile_to_deterministic_ddl_and_schema() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"generic-scalars","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"reading": {"primaryDataset":"test-dataset","route":"readings","mutationMode":"mutable",
            "fields":[
              {"id":"amount","type":"decimal","precision":6,"scale":2,"minimum":"-10.00","maximum":"9999.99","classification":"internal"},
              {"id":"location","type":"crs84-point","precision":4,"bbox":{"west":"100.0000","south":"10.0000","east":"110.0000","north":"20.0000"},"classification":"internal"},
              {"id":"payload","type":"structured","maximumBytes":256,"classification":"internal","schema":{
                "$schema":"https://json-schema.org/draft/2020-12/schema",
                "type":"object",
                "additionalProperties":false,
                "properties":{"batch":{"type":"string","maxLength":32}},
                "required":["batch"]
              }}
            ]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"records":[{
              "recordType":"reading","operations":["create","get","list","patch"],
              "readableFields":["amount","location","payload"],
              "writableFields":["amount","location","payload"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("generic scalar source parses");
    let first =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    let second =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles twice");
    assert_eq!(first, second);

    let ddl = first.ddl().script();
    assert!(ddl.contains("numeric(6,2)"));
    assert!(ddl.contains("jsonb_typeof"));
    assert!(ddl.contains("octet_length"));
    assert!(ddl.contains("^-?(0|[1-9]|[1-8][0-9]|90)(\\.[0-9]{1,4})?$"));
    let lower = ddl.to_ascii_lowercase();
    assert!(!lower.contains("postgis"));
    assert!(!lower.contains("geometry"));
    assert!(!lower.contains("geography"));

    let schema = first
        .artifacts()
        .get("generated/schemas/reading.schema.json")
        .expect("entity schema generated");
    let schema: Value = parse_json_strict(&schema.bytes).expect("schema is strict JSON");
    for name in ["amount", "location", "payload"] {
        assert_eq!(
            schema["properties"][name]["anyOf"][1],
            json!({"type": "null"})
        );
    }
    assert_eq!(schema["properties"]["amount"]["anyOf"][0]["type"], "string");
    assert_eq!(
        schema["properties"]["amount"]["anyOf"][0]["x-registry-decimalScale"],
        2
    );
    assert_eq!(
        schema["properties"]["location"]["anyOf"][0]["description"],
        "CRS84 GeoJSON Point with coordinates in [longitude, latitude] order."
    );
    assert_eq!(
        schema["properties"]["payload"]["anyOf"][0]["properties"]["batch"]["type"],
        "string"
    );
    assert_eq!(
        schema["properties"]["payload"]["anyOf"][0]["x-registry-maxBytes"],
        256
    );
}

#[test]
fn a_review_context_field_that_is_no_api_name_is_named() {
    for name in ["full-name", "recordId"] {
        let mut project = proposal_recovery_project(json!(["get", "submit", "cancel"]));
        project["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"] = json!({
            "id": "correction", "fields": {name: {"type": "input", "input": "value"}}
        });
        let project = parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap();
        let failure = compile_project(&project, &[], CompileProfile::Authoring)
            .expect_err("the review-context field has no API name");
        let found = failure
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "breg.proposal.context-name-invalid")
            .map(|diagnostic| (diagnostic.path.clone(), diagnostic.message.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            found,
            [(
                format!("actions[id=correct-name].execution.proposal.reviewContext.fields.{name}"),
                format!("Action `correct-name` names the review-context field `{name}`, which is not an API name; write it in camelCase with letters and digits only, such as `fullName`, and not as a name every Record has: `id`, `recordId`, `revision`, `createdAt`, `updatedAt` or `deletedAt`")
            )]
        );
    }
}

/// An `int64` field takes no bounds of its own: a constraint limits it.
#[test]
fn an_int64_bound_names_the_constraint_that_limits_a_number() {
    let project = |field: Value, constraints: Value| {
        parse_project_json(
            &serde_json::to_vec(&json!({
                "apiVersion": "id.registrystack.org/formats/breg/project/v1",
                "kind": "BRegProject",
                "project": {"id": "bounded", "version": "1", "defaultLanguage": "en",
                    "canonicalBaseIri": "https://authoring.example.test"},
                "datasets": {"test-dataset": {}},
                "recordTypes": {"reading": {"primaryDataset": "test-dataset", "route": "readings",
                    "mutationMode": "mutable", "fields": [field], "constraints": constraints}}
            }))
            .unwrap(),
        )
    };
    let failure = project(
        json!({"id": "level", "type": "int64", "minimum": 0, "classification": "internal"}),
        json!([]),
    )
    .expect_err("int64 takes no minimum");
    assert_eq!(failure.diagnostics().len(), 1);
    assert!(
        failure.diagnostics()[0].message.contains(
            "Remove `minimum`. To limit the number, add a constraint with `type: int-range`, `field` and `minimum` or `maximum` to the Record type that stores it."
        ),
        "{failure:?}"
    );

    let bounded = project(
        json!({"id": "level", "type": "int64", "classification": "internal"}),
        json!([{"type": "int-range", "field": "level", "minimum": 0}]),
    )
    .expect("the constraint carries the bound");
    compile_project(&bounded, &[], CompileProfile::Authoring).expect("the constraint compiles");
}

const FIELD_OPTION_CANARY: &str = "private-field-value-8472";

fn assert_field_option_diagnostics(failure: &CompileFailure, expected: &[(&str, &str, &str)]) {
    assert_eq!(failure.diagnostics().len(), expected.len());
    for (path, option, field_type) in expected {
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == *path)
            .unwrap_or_else(|| panic!("missing field-option diagnostic at {path}"));
        assert_eq!(diagnostic.code, "config.invalid-value");
        assert!(diagnostic.message.contains(&format!(
            "option `{option}` is incompatible with field type `{field_type}`"
        )));
        assert!(diagnostic.message.contains(&format!(
            "Remove `{option}`, or choose a type that accepts it, if it is allowed here: `"
        )));
        assert!(!diagnostic.message.contains(FIELD_OPTION_CANARY));
    }
}

#[test]
fn project_field_option_diagnostics_agree_for_json_and_yaml_without_values() {
    let json = format!(
        r#"{{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{{"id":"field-options","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
          "recordTypes":{{"reading":{{"primaryDataset":"test-dataset","route":"readings","mutationMode":"mutable",
            "fields":[{{"id":"flag","type":"boolean","precision":"{FIELD_OPTION_CANARY}","classification":"internal"}}]
          }}}},
          "actions":{{"inspect":{{
            "execution":{{"mode":"immediate"}},
            "inputs":[{{"id":"identifier","type":"uuid","maximumLength":"{FIELD_OPTION_CANARY}","classification":"internal"}}],
            "plan":{{"type":"fixed","effects":[]}}
          }}}},
          "valueTypes":{{"bounded-text":{{"type":"text","maximumLength":40,"target":"{FIELD_OPTION_CANARY}"}}}}
        }}"#
    );
    let yaml = format!(
        r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: field-options
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  reading:
    primaryDataset: test-dataset
    route: readings
    mutationMode: mutable
    fields:
      - id: flag
        type: boolean
        precision: {FIELD_OPTION_CANARY}
        classification: internal
actions:
  inspect:
    execution:
      mode: immediate
    inputs:
      - id: identifier
        type: uuid
        maximumLength: {FIELD_OPTION_CANARY}
        classification: internal
    plan:
      type: fixed
      effects: []
valueTypes:
  bounded-text:
    type: text
    maximumLength: 40
    target: {FIELD_OPTION_CANARY}
"#
    );
    let expected = [
        (
            "project.recordTypes.reading.fields[0].precision",
            "precision",
            "boolean",
        ),
        (
            "project.actions.inspect.inputs[0].maximumLength",
            "maximumLength",
            "uuid",
        ),
        ("project.valueTypes.bounded-text.target", "target", "text"),
    ];

    let json_failure = parse_project_json(json.as_bytes())
        .expect_err("JSON type-incompatible options are refused during parse");
    let yaml_failure = parse_project_yaml(yaml.as_bytes())
        .expect_err("YAML type-incompatible options are refused during parse");
    assert_field_option_diagnostics(&json_failure, &expected);
    assert_field_option_diagnostics(&yaml_failure, &expected);
}

#[test]
fn module_extension_field_option_diagnostics_agree_for_json_and_yaml_without_values() {
    let json = format!(
        r#"{{
          "apiVersion":"id.registrystack.org/formats/breg/module/v1",
          "kind":"BRegModule",
          "id":"extension-options",
          "version":"1",
          "extendRecordTypes":{{"reading":{{
            "fields":[{{"id":"observed-on","type":"date","schema":"{FIELD_OPTION_CANARY}","classification":"internal"}}]
          }}}}
        }}"#
    );
    let yaml = format!(
        r#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: extension-options
version: "1"
extendRecordTypes:
  reading:
    fields:
      - id: observed-on
        type: date
        schema: {FIELD_OPTION_CANARY}
        classification: internal
"#
    );
    let expected = [(
        "module.extendRecordTypes.reading.fields[0].schema",
        "schema",
        "date",
    )];

    let json_failure = parse_module_json(json.as_bytes())
        .expect_err("JSON module extension options are refused during parse");
    let yaml_failure = parse_module_yaml(yaml.as_bytes())
        .expect_err("YAML module extension options are refused during parse");
    assert_field_option_diagnostics(&json_failure, &expected);
    assert_field_option_diagnostics(&yaml_failure, &expected);
}

#[test]
fn scalar_grammar_is_exactly_the_typed_allowlist_and_rejects_json_or_reference_lists() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"scalar-allowlist","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{
            "target": {"primaryDataset":"test-dataset","route":"targets","mutationMode":"create-only"},
            "record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
              "fields":[
                {"id":"flag","type":"boolean","classification":"internal"},
                {"id":"code","type":"string","maximumLength":32,"classification":"internal"},
                {"id":"notes","type":"text","maximumLength":1024,"classification":"internal"},
                {"id":"count","type":"int64","classification":"internal"},
                {"id":"amount","type":"decimal","precision":6,"scale":2,"classification":"internal"},
                {"id":"day","type":"date","classification":"internal"},
                {"id":"observed-at","type":"timestamp","classification":"internal"},
                {"id":"external-id","type":"uuid","classification":"internal"},
                {"id":"status","type":"vocabulary-code","vocabulary":"status","classification":"internal"},
                {"id":"target","type":"reference","target":"target","classification":"internal"},
                {"id":"location","type":"crs84-point","precision":4,"classification":"internal"},
                {"id":"payload","type":"structured","maximumBytes":256,"classification":"internal","schema":{"type":"object","additionalProperties":false}}
              ]
            }
          },
          "vocabularies":{"status": {"values":["active","closed"]}}
        }"#,
    )
    .expect("every approved scalar form parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("every approved scalar form compiles");

    let approved: Vec<_> = project.entities[0]
        .fields
        .iter()
        .map(|field| match &field.field_type {
            FieldTypeSource::Boolean => "boolean",
            FieldTypeSource::String { .. } => "string",
            FieldTypeSource::Text { .. } => "text",
            FieldTypeSource::Int64 => "int64",
            FieldTypeSource::Decimal { .. } => "decimal",
            FieldTypeSource::Date => "date",
            FieldTypeSource::Timestamp => "timestamp",
            FieldTypeSource::Uuid => "uuid",
            FieldTypeSource::VocabularyCode { .. } => "vocabulary-code",
            FieldTypeSource::Reference { .. } => "reference",
            FieldTypeSource::Crs84Point { .. } => "crs84-point",
            FieldTypeSource::Crs84Polygon { .. } => "crs84-polygon",
            FieldTypeSource::Structured { .. } => "structured",
        })
        .collect();
    assert_eq!(
        approved,
        [
            "boolean",
            "string",
            "text",
            "int64",
            "decimal",
            "date",
            "timestamp",
            "uuid",
            "vocabulary-code",
            "reference",
            "crs84-point",
            "structured",
        ]
    );

    let refused = [
        (
            r#"{"id":"unvalidated-json-canary","type":"json","classification":"internal"}"#,
            "unvalidated-json-canary",
        ),
        (
            r#"{"id":"reference-list-canary","type":"reference-list","target":"target","classification":"internal"}"#,
            "reference-list-canary",
        ),
        (
            r#"{"id":"reference-target-list-canary","type":"reference","target":["target"],"classification":"internal"}"#,
            "reference-target-list-canary",
        ),
    ];
    for (field, canary) in refused {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"scalar-allowlist","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"record":{{"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
                "fields":[{field}]
              }}}}
            }}"#
        );
        let failure = parse_project_json(source.as_bytes())
            .expect_err("unapproved scalar or reference-list forms fail strict parsing");
        assert_eq!(
            failure.diagnostics()[0].code,
            if canary == "reference-target-list-canary" {
                "config.expected-string"
            } else {
                "config.unknown-variant"
            }
        );
        let rendered = format!(
            "{failure:?}\n{failure}\n{}",
            serde_json::to_string(&failure).expect("diagnostic serializes")
        );
        assert!(!rendered.contains(canary));
    }
}

#[test]
fn generic_scalar_option_and_schema_negatives_fail_before_ddl_generation() {
    let cases = [
        (
            r#"{"id":"amount","type":"decimal","precision":39,"scale":2,"classification":"internal"}"#,
            "config.out-of-range",
        ),
        (
            r#"{"id":"amount","type":"decimal","precision":4,"scale":2,"minimum":"01.00","classification":"internal"}"#,
            "breg.field.decimal-bounds-invalid",
        ),
        (
            r#"{"id":"location","type":"crs84-point","precision":10,"classification":"internal"}"#,
            "config.invalid-value",
        ),
        (
            r#"{"id":"location","type":"crs84-point","precision":4,"bbox":{"west":"110.0000","south":"10.0000","east":"100.0000","north":"20.0000"},"classification":"internal"}"#,
            "breg.field.crs84-point-bounds-invalid",
        ),
        (
            r#"{"id":"payload","type":"structured","maximumBytes":0,"classification":"internal","schema":{"type":"object","additionalProperties":false}}"#,
            "config.out-of-range",
        ),
        (
            r#"{"id":"payload","type":"structured","maximumBytes":256,"classification":"internal","schema":{"type":"object","properties":{"code":{"type":"string"}}}}"#,
            "breg.field.structured-schema-invalid",
        ),
        (
            r#"{"id":"payload","type":"structured","maximumBytes":256,"classification":"internal","schema":{}}"#,
            "breg.field.structured-schema-invalid",
        ),
        (
            r#"{"id":"payload","type":"structured","maximumBytes":256,"classification":"internal","schema":{"$ref":"https://schema.example.invalid/payload"}}"#,
            "breg.field.structured-schema-invalid",
        ),
    ];

    for (field, code) in cases {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"generic-scalars","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"reading":{{"primaryDataset":"test-dataset","route":"readings","mutationMode":"mutable",
                "fields":[{field}]
              }}}},
              "accessProfiles":{{"operator":{{"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{{"records":[{{"rowBoundaries": "unrestricted", "recordType":"reading","operations":["get"],"readableFields":["{}"]}}]}}}}}}
            }}"#,
            if field.contains("\"amount\"") {
                "amount"
            } else if field.contains("\"location\"") {
                "location"
            } else {
                "payload"
            }
        );
        // A bound the reader states is refused when the project is read; a
        // rule that relates members or reads the embedded schema is refused
        // when it compiles.
        let failure = match parse_project_yaml(source.as_bytes()) {
            Ok(project) => compile_project(&project, &[], CompileProfile::Authoring)
                .expect_err("invalid generic scalar configuration fails compilation"),
            Err(failure) => failure,
        };
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "{failure:?}"
        );
    }
}

#[test]
fn decimal_bound_diagnostic_names_the_record_field_and_scale_rule() {
    let mut project = multi_dataset_project();
    let field = project.entities[0]
        .fields
        .iter_mut()
        .find(|field| field.id == "name")
        .unwrap();
    field.field_type = registry_breg::contract::FieldTypeSource::Decimal {
        precision: 6,
        scale: 2,
        minimum: Some("1.0".to_owned()),
        maximum: Some("99.99".to_owned()),
    };
    let failure = compile_project(&project, &[], CompileProfile::Authoring).unwrap_err();
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.field.decimal-bounds-invalid")
        .unwrap();
    assert_eq!(diagnostic.path, "recordTypes[id=person].fields[id=name]");
    assert!(diagnostic
        .message
        .contains("exactly scale fractional digits"));
}

#[test]
fn decimal_bound_diagnostic_names_the_scale_and_ordering_rules() {
    for (precision, scale, minimum, maximum, rule) in [
        (2, 3, None, None, "scale must not exceed precision"),
        (
            6,
            2,
            Some("50.00"),
            Some("10.00"),
            "minimum must not exceed maximum",
        ),
    ] {
        let mut project = multi_dataset_project();
        let field = project.entities[0]
            .fields
            .iter_mut()
            .find(|field| field.id == "name")
            .unwrap();
        field.field_type = registry_breg::contract::FieldTypeSource::Decimal {
            precision,
            scale,
            minimum: minimum.map(str::to_owned),
            maximum: maximum.map(str::to_owned),
        };
        let failure = compile_project(&project, &[], CompileProfile::Authoring).unwrap_err();
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "breg.field.decimal-bounds-invalid")
            .unwrap();
        assert!(diagnostic.message.contains(rule), "{}", diagnostic.message);
    }
}

#[test]
fn reusable_decimal_bound_diagnostic_names_capacity_and_preserves_valid_bounds() {
    let mut project = multi_dataset_project();
    project.value_types.insert(
        "bounded-decimal".to_owned(),
        registry_breg::contract::FieldTypeSource::Decimal {
            precision: 2,
            scale: 0,
            minimum: Some("100".to_owned()),
            maximum: None,
        },
    );
    let failure = compile_project(&project, &[], CompileProfile::Authoring).unwrap_err();
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.field.decimal-bounds-invalid")
        .expect("the reusable decimal refusal is reported");
    assert_eq!(diagnostic.path, "valueTypes.bounded-decimal");
    assert!(
        diagnostic
            .message
            .contains("integer digits that fit precision minus scale"),
        "{diagnostic:?}"
    );

    project.value_types.insert(
        "bounded-decimal".to_owned(),
        registry_breg::contract::FieldTypeSource::Decimal {
            precision: 2,
            scale: 0,
            minimum: Some("-99".to_owned()),
            maximum: Some("99".to_owned()),
        },
    );
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("canonical reusable bounds that fit the declared precision compile");
}

#[test]
fn action_decimal_bound_diagnostic_names_capacity_and_preserves_valid_bounds() {
    let source = |minimum: &str, maximum: Option<&str>| {
        let mut input = json!({
            "id": "amount",
            "type": "decimal",
            "precision": 2,
            "scale": 0,
            "minimum": minimum,
            "required": true,
            "classification": "internal"
        });
        if let Some(maximum) = maximum {
            input["maximum"] = json!(maximum);
        }
        json!({
            "datasets": {"test-dataset": {}},
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "decimal-action",
                "version": "1",
                "defaultLanguage": "en",
                "canonicalBaseIri": "https://authoring.example.test"
            },
            "recordTypes": {"entry": {
                "primaryDataset": "test-dataset",
                "route": "entries",
                "mutationMode": "create-only",
                "fields": [{
                    "id": "amount",
                    "type": "decimal",
                    "precision": 2,
                    "scale": 0,
                    "minimum": "-99",
                    "maximum": "99",
                    "classification": "internal"
                }]
            }},
            "actions": {"create-entry": {
                "execution": {"mode": "immediate"},
                "inputs": [input],
                "plan": {"type": "fixed", "effects": [{
                    "id": "entry",
                    "target": {"recordType": "entry"},
                    "operation": "create",
                    "set": {"amount": {"fromInput": "amount"}}
                }]}
            }},
            "accessProfiles": {"operator": {
                "default": true,
                "principalClaim": "principal",
                "requiredScopes": ["records:write"],
                "permissions": {"actions": [{
                    "action": "create-entry",
                    "operations": ["invoke"],
                    "targets": [{"recordType": "entry", "rowBoundaries": "unrestricted"}],
                    "results": ["entry"]
                }]}
            }}
        })
    };

    let project =
        parse_project_json(&serde_json::to_vec(&source("100", None)).expect("source serializes"))
            .expect("invalid decimal bounds remain compiler input");
    let failure = compile_project(&project, &[], CompileProfile::Authoring).unwrap_err();
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.action.input-decimal-bounds-invalid")
        .expect("the action input decimal refusal is reported");
    assert_eq!(diagnostic.path, "actions[create-entry].inputs[]");
    assert!(
        diagnostic
            .message
            .contains("integer digits that fit precision minus scale"),
        "{diagnostic:?}"
    );

    let project = parse_project_json(
        &serde_json::to_vec(&source("-99", Some("99"))).expect("source serializes"),
    )
    .expect("valid decimal bounds parse");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("canonical action input bounds that fit the declared precision compile");
}

#[test]
fn crs84_point_and_structured_fields_cannot_be_row_boundaries_until_equality_is_defined() {
    for field in [
        r#"{"id":"location","type":"crs84-point","precision":4,"classification":"internal"}"#,
        r#"{"id":"payload","type":"structured","maximumBytes":256,"classification":"internal","schema":{"type":"object","additionalProperties":false}}"#,
    ] {
        let field_id = if field.contains("\"location\"") {
            "location"
        } else {
            "payload"
        };
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"generic-scalars","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"reading":{{"primaryDataset":"test-dataset","route":"readings","mutationMode":"mutable",
                "fields":[{field}]
              }}}},
              "accessProfiles":{{"operator":{{"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{{"records":[{{
                  "recordType":"reading","operations":["get"],
                  "readableFields":["{field_id}"],
                  "rowBoundaries":[{{"field":"{field_id}","claim":"claim","operator":"equals"}}]
                }}]}}
              }}}}
            }}"#
        );
        let project = parse_project_json(source.as_bytes()).expect("source shape parses");
        let failure = compile_project(&project, &[], CompileProfile::Authoring)
            .expect_err("unsupported row-boundary field type fails compilation");
        assert!(failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.access-profile.row-boundary-type-unsupported"
        }));
    }
}

#[test]
fn geojson_and_bbox_compile_only_for_direct_current_lists() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"spatial-authoring","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable","classification":"internal",
            "fields":[
              {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
              {"id":"location","type":"crs84-point","precision":6,"required":true,"classification":"internal"},
              {"id":"valid-from","type":"timestamp","validTimeRole":"valid-from","required":true,"classification":"internal"},
              {"id":"valid-to","type":"timestamp","validTimeRole":"valid-to","classification":"internal"},
              {"id":"scope","type":"string","maximumLength":32,"required":true,"classification":"internal"}
            ],
            "geojson":{"geometryField":"location"},
            "temporal":{"startField":"valid-from","endField":"valid-to"},
            "constraints":[{
              "id":"scope-time",
              "type":"temporal-non-overlap",
              "scopeFields":["scope"],
              "startField":"valid-from",
              "endField":"valid-to"
            }]
          }},
          "accessProfiles":{"map-reader": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"site","operations":["get","list"],"readableFields":["code","location","valid-from","valid-to","scope"],
              "spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":0.25,"maximumLatitudeSpanDegrees":1.5}},
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("spatial source shape parses");
    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("spatial authoring compiles");
    assert_eq!(
        compiled.entities()["site"]
            .geojson
            .as_ref()
            .expect("GeoJSON binding compiles")
            .geometry_field,
        "location"
    );

    let base = compiled
        .queries()
        .operations
        .iter()
        .find(|operation| operation.id == "records.site.map-reader.list")
        .expect("direct list query compiles");
    let bbox = base
        .spatial
        .as_ref()
        .and_then(|spatial| spatial.bbox.as_ref())
        .expect("direct current list carries bbox capability");
    assert_eq!(bbox.geometry_field, "location");
    assert_eq!(bbox.maximum_longitude_span_degrees.to_string(), "0.25");
    assert_eq!(bbox.maximum_latitude_span_degrees.to_string(), "1.5");
    assert!(base.processing_fields.contains(&"location".to_owned()));

    for id in [
        "records.site.map-reader.current",
        "records.site.map-reader.as-of",
    ] {
        let operation = compiled
            .queries()
            .operations
            .iter()
            .find(|operation| operation.id == id)
            .expect("temporal query variant compiles");
        assert!(
            operation.spatial.is_none(),
            "temporal query inventory must not inherit bbox authority"
        );
    }

    let ordinary = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"ordinary","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}]
          }},
          "accessProfiles":{"reader": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"entry","operations":["list"],"readableFields":["code"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("ordinary project compiles");
    let ordinary_json =
        serde_json::to_value(&ordinary).expect("compiled ordinary project serializes");
    assert!(!ordinary_json["entities"]["entry"]
        .as_object()
        .expect("compiled entity is an object")
        .contains_key("geojson"));
    assert!(ordinary_json["queryInventory"]["operations"]
        .as_array()
        .expect("operations are serialized")
        .iter()
        .all(|operation| !operation
            .as_object()
            .expect("operation is an object")
            .contains_key("spatial")));
}

#[test]
fn bbox_authoring_requires_declared_readable_primary_point_and_bounded_spans() {
    let cases = [
        (
            r#""geojson":{"geometryField":"missing"}"#,
            r#""operations":["list"],"readableFields":["code","location"],"spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":2,"maximumLatitudeSpanDegrees":2}}"#,
            "breg.geojson.geometry-field-unknown",
            "recordTypes[id=site].geojson.geometryField",
        ),
        (
            r#""geojson":{"geometryField":"code"}"#,
            r#""operations":["list"],"readableFields":["code","location"],"spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":2,"maximumLatitudeSpanDegrees":2}}"#,
            "breg.geojson.geometry-field-type-unsupported",
            "recordTypes[id=site].geojson.geometryField",
        ),
        (
            r#""geojson":{"geometryField":"location"}"#,
            r#""operations":["list"],"readableFields":["code","location"],"spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":0,"maximumLatitudeSpanDegrees":2}}"#,
            "breg.access-profile.spatial-queries-bbox-maximum-longitude-span-degrees-invalid",
            "recordTypes[id=site].accessProfiles[].spatialQueries.bbox.maximumLongitudeSpanDegrees",
        ),
        (
            r#""geojson":{"geometryField":"location"}"#,
            r#""operations":["list"],"readableFields":["code","location"],"spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":361,"maximumLatitudeSpanDegrees":2}}"#,
            "breg.access-profile.spatial-queries-bbox-maximum-longitude-span-degrees-invalid",
            "recordTypes[id=site].accessProfiles[].spatialQueries.bbox.maximumLongitudeSpanDegrees",
        ),
        (
            r#""geojson":{"geometryField":"location"}"#,
            r#""operations":["list"],"readableFields":["code","location"],"spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":2,"maximumLatitudeSpanDegrees":181}}"#,
            "breg.access-profile.spatial-queries-bbox-maximum-latitude-span-degrees-invalid",
            "recordTypes[id=site].accessProfiles[].spatialQueries.bbox.maximumLatitudeSpanDegrees",
        ),
        (
            r#""geojson":{"geometryField":"location"}"#,
            r#""operations":["list"],"readableFields":["code","location"],"spatialQueries":{}"#,
            "breg.access-profile.spatial-queries-empty",
            "recordTypes[id=site].accessProfiles[].spatialQueries",
        ),
        (
            r#""geojson":{"geometryField":"location"}"#,
            r#""operations":["list"],"readableFields":["code"],"spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":2,"maximumLatitudeSpanDegrees":2}}"#,
            "breg.access-profile.spatial-queries-bbox-geometry-not-readable",
            "recordTypes[id=site].accessProfiles[].readableFields",
        ),
        (
            r#""geojson":{"geometryField":"location"}"#,
            r#""operations":["get"],"readableFields":["code","location"],"spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":2,"maximumLatitudeSpanDegrees":2}}"#,
            "breg.access-profile.spatial-queries-bbox-list-required",
            "recordTypes[id=site].accessProfiles[].spatialQueries.bbox",
        ),
    ];

    for (geojson, grant, code, path) in cases {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"spatial-negative","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"site":{{"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable","classification":"internal",
                "fields":[
                  {{"id":"code","type":"string","maximumLength":32,"classification":"internal"}},
                  {{"id":"location","type":"crs84-point","precision":6,"classification":"internal"}}
                ],
                {geojson}
              }}}},
              "accessProfiles":{{"map-reader":{{"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{{"records":[{{
                  "rowBoundaries": "unrestricted", "recordType":"site",{grant}
                }}]}}
              }}}}
            }}"#
        );
        let project = parse_project_json(source.as_bytes()).expect("source shape parses");
        let failure = compile_project(&project, &[], CompileProfile::Authoring)
            .expect_err("invalid bbox authoring is refused");
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .expect("expected spatial diagnostic is reported");
        assert_eq!(diagnostic.path, path);
    }
}

#[test]
fn bbox_authoring_is_strict_and_does_not_make_points_scalar_query_fields() {
    let strict_failure = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"spatial-strict","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable",
            "fields":[{"id":"location","type":"crs84-point","precision":6,"classification":"internal"}],
            "geojson":{"geometryField":"location"}
          }},
          "accessProfiles":{"map-reader": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"site","operations":["list"],"readableFields":["location"],
              "spatialQueries":{"bbox":{"geometryField":"location","maximumLongitudeSpanDegrees":2,"maximumLatitudeSpanDegrees":2}},
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect_err("bbox does not accept duplicate geometry declaration");
    assert_eq!(strict_failure.diagnostics()[0].code, "config.unknown-key");

    for (member, code, message_fragment) in [
        (
            r#""filterableFields":["location"]"#,
            "breg.query.filter-field-type-unsupported",
            "spatialQueries.bbox",
        ),
        (
            r#""sortableFields":["location"]"#,
            "breg.query.sort-field-type-unsupported",
            "spatialQueries.bbox",
        ),
    ] {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"point-scalar-negative","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"site":{{"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable",
                "fields":[{{"id":"location","type":"crs84-point","precision":6,"classification":"internal"}}]
              }}}},
              "accessProfiles":{{"reader":{{"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{{"records":[{{
                  "rowBoundaries": "unrestricted", "recordType":"site","operations":["list"],"readableFields":["location"],{member}
                }}]}}
              }}}}
            }}"#
        );
        let project = parse_project_json(source.as_bytes()).expect("source shape parses");
        let failure = compile_project(&project, &[], CompileProfile::Authoring)
            .expect_err("point scalar query field is refused");
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .expect("expected scalar query diagnostic is reported");
        assert!(diagnostic.message.contains(message_fragment));
    }
}

#[test]
fn modules_can_add_geojson_once_but_conflicting_geometry_is_refused() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"module-spatial","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "modules":{"maps": {"version":"1"}},
          "recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable",
            "fields":[
              {"id":"code","type":"string","maximumLength":32,"classification":"internal"},
              {"id":"location","type":"crs84-point","precision":6,"classification":"internal"},
              {"id":"alternate","type":"crs84-point","precision":6,"classification":"internal"}
            ]
          }},
          "accessProfiles":{"map-reader": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"site","operations":["list"],"readableFields":["code","location"],
              "spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":2,"maximumLatitudeSpanDegrees":2}},
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("project parses");
    let module = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"maps","version":"1",
          "extendRecordTypes":{"site": {"geojson":{"geometryField":"location"}}}
        }"#,
    )
    .expect("module parses");
    let compiled = compile_project(&project, &[module], CompileProfile::Authoring)
        .expect("module may add a missing GeoJSON geometry binding");
    assert_eq!(
        compiled.entities()["site"]
            .geojson
            .as_ref()
            .expect("module binding compiles")
            .geometry_field,
        "location"
    );

    let mut project_with_geojson = project.clone();
    project_with_geojson.entities[0].geojson = Some(registry_breg::contract::GeoJsonSource {
        geometry_field: "location".to_owned(),
    });
    let conflicting = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"maps","version":"1",
          "extendRecordTypes":{"site": {"geojson":{"geometryField":"alternate"}}}
        }"#,
    )
    .expect("conflicting module parses");
    let failure = compile_project(
        &project_with_geojson,
        &[conflicting],
        CompileProfile::Authoring,
    )
    .expect_err("conflicting GeoJSON geometry binding is refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.extension.geojson-conflict")
        .expect("conflict diagnostic is reported");
    assert_eq!(
        diagnostic.path,
        "recordTypes[id=site].geojson.geometryField"
    );
}

#[test]
fn closed_constraint_grammar_compiles_typed_checks_and_refuses_expression_escape_hatches() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"constraint-matrix","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{
            "parent": {"primaryDataset":"test-dataset","route":"parents","mutationMode":"create-only"},
            "record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
              "fields":[
                {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"internal"},
                {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
                {"id":"revoked-at","type":"timestamp","classification":"internal"},
                {"id":"status","type":"vocabulary-code","vocabulary":"status","required":true,"classification":"internal"},
                {"id":"count","type":"int64","required":true,"classification":"internal"},
                {"id":"capacity","type":"int64","required":true,"classification":"internal"},
                {"id":"floor","type":"int64","required":true,"classification":"internal"},
                {"id":"ceiling","type":"int64","required":true,"classification":"internal"},
                {"id":"starts-on","type":"date","required":true,"classification":"internal"},
                {"id":"ends-on","type":"date","required":true,"classification":"internal"},
                {"id":"observed-at","type":"timestamp","required":true,"classification":"internal"},
                {"id":"expires-at","type":"timestamp","required":true,"classification":"internal"},
                {"id":"quantity","type":"int64","required":true,"classification":"internal"},
                {"id":"amount","type":"decimal","precision":8,"scale":2,"minimum":"-100.00","maximum":"100.00","classification":"internal"},
                {"id":"parent","type":"reference","target":"parent","onDelete":"restrict","required":true,"classification":"internal"},
                {"id":"alternate-parent","type":"reference","target":"parent","onDelete":"restrict","classification":"internal"},
                {"id":"scope","type":"string","maximumLength":32,"required":true,"classification":"internal"},
                {"id":"valid-from","type":"timestamp","validTimeRole":"valid-from","required":true,"classification":"internal"},
                {"id":"valid-to","type":"timestamp","validTimeRole":"valid-to","classification":"internal"}
              ],
              "temporal":{"startField":"valid-from","endField":"valid-to"},
              "constraints":[
                {"id":"composite-key","type":"unique","fields":["jurisdiction","code"]},
                {"id":"active-code","type":"unique","fields":["code"],"activeOnly":true,"when":{"allOf":[
                  {"field":"status","equals":"active"},
                  {"field":"revoked-at","isNull":true}
                ]}},
                {"id":"int-less","type":"compare","left":"count","operator":"less-than","right":"capacity"},
                {"id":"date-less-or-equal","type":"compare","left":"starts-on","operator":"less-than-or-equal","right":"ends-on"},
                {"id":"timestamp-greater","type":"compare","left":"expires-at","operator":"greater-than","right":"observed-at"},
                {"id":"int-greater-or-equal","type":"compare","left":"ceiling","operator":"greater-than-or-equal","right":"floor"},
                {"id":"quantity-range","type":"int-range","field":"quantity","minimum":0,"maximum":100},
                {"id":"status-membership","type":"vocabulary","field":"status","values":["active","paused"]},
                {"id":"scope-time","type":"temporal-non-overlap","scopeFields":["scope"],"startField":"valid-from","endField":"valid-to"}
              ]
            }
          },
          "vocabularies":{"status": {"values":["active","paused","closed"]}}
        }"#,
    )
    .expect("the closed typed constraint matrix parses");
    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("the closed typed constraint matrix compiles");
    let record = &compiled.entities()["record"];

    let kinds = record
        .constraints
        .values()
        .map(|constraint| match constraint {
            ConstraintSource::Unique { when: None, .. } => "composite-unique",
            ConstraintSource::Unique { when: Some(_), .. } => "partial-unique",
            ConstraintSource::Compare { .. } => "compare",
            ConstraintSource::IntRange { .. } => "int-range",
            ConstraintSource::Vocabulary { .. } => "vocabulary",
            ConstraintSource::TemporalNonOverlap { .. } => "temporal-non-overlap",
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        kinds,
        [
            "compare",
            "composite-unique",
            "int-range",
            "partial-unique",
            "temporal-non-overlap",
            "vocabulary",
        ]
        .into_iter()
        .collect()
    );
    assert!(matches!(
        &record.constraints["composite-key"],
        ConstraintSource::Unique { fields, when: None, .. }
            if fields == &["jurisdiction".to_owned(), "code".to_owned()]
    ));
    assert!(matches!(
        &record.constraints["active-code"],
        ConstraintSource::Unique { fields, active_only: true, when: Some(registry_platform_predicate::PredicateExpr::AllOf(items)), .. }
            if fields == &["code".to_owned()] && items.len() == 2
    ));

    let comparison_operators = record
        .constraints
        .values()
        .filter_map(|constraint| match constraint {
            ConstraintSource::Compare { operator, .. } => Some(match operator {
                ComparisonOperator::LessThan => "less-than",
                ComparisonOperator::LessThanOrEqual => "less-than-or-equal",
                ComparisonOperator::GreaterThan => "greater-than",
                ComparisonOperator::GreaterThanOrEqual => "greater-than-or-equal",
            }),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        comparison_operators,
        [
            "greater-than",
            "greater-than-or-equal",
            "less-than",
            "less-than-or-equal",
        ]
        .into_iter()
        .collect()
    );

    for (field, required) in [("parent", true), ("alternate-parent", false)] {
        let compiled_field = &record.fields[field];
        assert_eq!(compiled_field.required, required);
        assert!(matches!(
            &compiled_field.field_type,
            FieldTypeSource::Reference {
                target,
                on_delete: ReferenceDelete::Restrict,
            } if target == "parent"
        ));
        let reference = compiled
            .ddl()
            .statements
            .iter()
            .find(|statement| statement.id == format!("entity.record.field.{field}.reference"))
            .expect("each reference has compiler-owned DDL");
        assert_eq!(reference.kind, DdlStatementKind::Reference);
        assert!(reference.sql.ends_with("ON DELETE RESTRICT"));
    }

    let table = compiled
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == "entity.record.table")
        .expect("record table DDL exists");
    let optional_reference = &record.fields["alternate-parent"].physical_name;
    assert!(table
        .sql
        .contains(&format!("\"{optional_reference}\" uuid")));
    assert!(!table
        .sql
        .contains(&format!("\"{optional_reference}\" uuid NOT NULL")));
    let amount = &record.fields["amount"].physical_name;
    assert!(table.sql.contains(&format!(
        "\"{amount}\" numeric(8,2) CHECK (\"{amount}\" >= -100.00 AND \"{amount}\" <= 100.00)"
    )));

    let statement = |id: &str| {
        compiled
            .ddl()
            .statements
            .iter()
            .find(|statement| statement.id == format!("entity.record.constraint.{id}"))
            .unwrap_or_else(|| panic!("constraint DDL exists for {id}"))
    };
    assert!(statement("composite-key").sql.contains(" UNIQUE ("));
    assert!(statement("active-code")
        .sql
        .starts_with("CREATE UNIQUE INDEX "));
    for id in [
        "int-less",
        "date-less-or-equal",
        "timestamp-greater",
        "int-greater-or-equal",
        "quantity-range",
        "status-membership",
    ] {
        assert!(statement(id).sql.contains(" CHECK ("));
    }
    assert!(statement("quantity-range").sql.contains(" >= 0 AND "));
    assert!(statement("quantity-range").sql.contains(" <= 100"));
    assert!(statement("status-membership")
        .sql
        .contains(" IN ('active', 'paused')"));
    assert!(statement("scope-time").sql.contains("EXCLUDE USING gist"));
    assert!(statement("scope-time").sql.contains("tstzrange"));
    assert!(compiled.ddl().statements.iter().any(|statement| {
        statement.id == "entity.record.constraint.temporal-order"
            && statement.sql.contains(" IS NULL OR ")
            && statement.sql.contains(" < ")
    }));

    for (constraint, canary) in [
        (
            r#"{"kind":"check","expression":"sql-expression-canary"}"#,
            "sql-expression-canary",
        ),
        (
            r#"{"type":"compare","left":"left","operator":"less-than","right":"right","sql":"sql-fragment-canary"}"#,
            "sql-fragment-canary",
        ),
        (
            r#"{"type":"int-range","field":"left","minimum":0,"expression":"general-expression-canary"}"#,
            "general-expression-canary",
        ),
    ] {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"constraint-matrix","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"record":{{"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
                "fields":[
                  {{"id":"left","type":"int64","classification":"internal"}},
                  {{"id":"right","type":"int64","classification":"internal"}}
                ],
                "constraints":[{constraint}]
              }}}}
            }}"#
        );
        let failure = parse_project_json(source.as_bytes())
            .expect_err("SQL and general expression forms fail strict parsing");
        assert_eq!(
            failure.diagnostics()[0].code,
            if constraint.contains("\"kind\"") {
                "config.missing-key"
            } else {
                "config.unknown-key"
            }
        );
        let rendered = format!(
            "{failure:?}\n{failure}\n{}",
            serde_json::to_string(&failure).expect("diagnostic serializes")
        );
        assert!(!rendered.contains(canary));
    }

    let cascade = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"constraint-matrix","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
            "fields":[{"id":"cascade-reference-canary","type":"reference","target":"record","onDelete":"cascade","classification":"internal"}]
          }}
        }"#,
    )
    .expect_err("reference deletion behavior is closed to restrict");
    assert_eq!(cascade.diagnostics()[0].code, "config.unknown-variant");
    let rendered = format!(
        "{cascade:?}\n{cascade}\n{}",
        serde_json::to_string(&cascade).expect("diagnostic serializes")
    );
    assert!(!rendered.contains("cascade-reference-canary"));
}

#[test]
fn partial_unique_when_predicates_are_strictly_tagged_and_closed() {
    let unknown_member = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
            "fields":[
              {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
              {"id":"status","type":"vocabulary-code","vocabulary":"status","required":true,"classification":"internal"}
            ],
            "constraints":[{
              "type":"unique","fields":["code"],
              "when":{"field":"status","equals":"active","sql":"record_lifecycle = 'active'"}
            }]
          }},
          "vocabularies":{"status": {"values":["active","closed"]}}
        }"#,
    )
    .expect_err("predicate members are closed");
    assert_eq!(unknown_member.diagnostics()[0].code, "config.unknown-key");
    assert!(!serde_json::to_string(&unknown_member)
        .expect("diagnostic serializes")
        .contains("record_lifecycle"));

    let legacy_list = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"}],
            "constraints":[{
              "type":"unique","fields":["code"],
              "when":[{"type":"active-lifecycle","value":"tombstoned"}]
            }]
          }}
        }"#,
    )
    .expect_err("when predicates use the unified mapping shape, not a list");
    assert_eq!(legacy_list.diagnostics()[0].code, "config.invalid-type");
}

#[test]
fn partial_unique_typed_literals_are_canonical_for_each_supported_field_type() {
    let source = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
        "fields":[
          {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"flag","type":"boolean","classification":"internal"},
          {"id":"count","type":"int64","classification":"internal"},
          {"id":"amount","type":"decimal","precision":6,"scale":2,"minimum":"0.00","maximum":"9999.99","classification":"internal"},
          {"id":"day","type":"date","classification":"internal"},
          {"id":"seen-at","type":"timestamp","classification":"internal"},
          {"id":"owner","type":"uuid","classification":"internal"},
          {"id":"status","type":"vocabulary-code","vocabulary":"status","classification":"internal"}
        ],
        "constraints":[{
          "type":"unique","fields":["code"],
          "when":{"allOf":[
            {"field":"flag","equals":true},
            {"field":"count","equals":42},
            {"field":"amount","equals":"12.30"},
            {"field":"day","equals":"2026-08-29"},
            {"field":"seen-at","equals":"2026-08-29T10:20:30Z"},
            {"field":"owner","equals":"123e4567-e89b-12d3-a456-426614174000"},
            {"field":"status","equals":"active"}
          ]}
        }]
      }},
      "vocabularies":{"status": {"values":["active","closed"]}}
    }"#;
    let compiled = compile_json(source).expect("canonical literals compile");
    let ddl = compiled.ddl().script();
    assert!(ddl.contains("'true'::boolean"));
    assert!(ddl.contains("'42'::bigint"));
    assert!(ddl.contains("'12.30'::numeric"));
    assert!(ddl.contains("'2026-08-29'::date"));
    assert!(ddl.contains("'2026-08-29T10:20:30Z'::timestamptz"));
    assert!(ddl.contains("'123e4567-e89b-12d3-a456-426614174000'::uuid"));
}

#[test]
fn partial_unique_rejects_invalid_literals_and_json_predicate_fields() {
    let cases = [
        (
            r#"{"id":"amount","type":"decimal","precision":6,"scale":2,"classification":"internal"}"#,
            r#"{"field":"amount","equals":"1.2x"}"#,
            "predicate.literal-type",
        ),
        (
            r#"{"id":"seen-at","type":"timestamp","classification":"internal"}"#,
            r#"{"field":"seen-at","equals":"not-a-timestamp"}"#,
            "predicate.literal-type",
        ),
        (
            r#"{"id":"owner","type":"uuid","classification":"internal"}"#,
            r#"{"field":"owner","equals":"123E4567-E89B-12D3-A456-426614174000"}"#,
            "predicate.literal-type",
        ),
        (
            r#"{"id":"shape","type":"crs84-point","precision":4,"classification":"internal"}"#,
            r#"{"field":"shape","isNull":false}"#,
            "predicate.test-type",
        ),
        (
            r#"{"id":"payload","type":"structured","maximumBytes":256,"classification":"internal","schema":{"type":"object","additionalProperties":false}}"#,
            r#"{"field":"payload","equals":"x"}"#,
            "predicate.test-type",
        ),
    ];

    for (field, predicate, code) in cases {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"entry":{{"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
                "fields":[
                  {{"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"}},
                  {field}
                ],
                "constraints":[{{"type":"unique","fields":["code"],"when":{predicate}}}]
              }}}}
            }}"#
        );
        let failure = compile_json(source.as_bytes()).expect_err("invalid partial predicate fails");
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "missing {code}: {:?}",
            failure.diagnostics()
        );
    }
}

#[test]
fn partial_unique_rejects_empty_unknown_duplicate_and_contradictory_when_predicates() {
    let cases = [
        (r#"{"allOf":[]}"#, "predicate.group-size"),
        (
            r#"{"field":"missing","equals":"one"}"#,
            "predicate.field-unknown",
        ),
        (
            r#"{"output":"status-holds","equals":true}"#,
            "predicate.test-not-allowed",
        ),
        (
            r#"{"not":{"field":"optional","isNull":true}}"#,
            "predicate.negation-redundant",
        ),
        (
            r#"{"field":"optional","in":["one","one"]}"#,
            "predicate.in-size",
        ),
    ];

    for (when, code) in cases {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"entry":{{"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
                "fields":[
                  {{"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"}},
                  {{"id":"required","type":"string","maximumLength":32,"required":true,"classification":"internal"}},
                  {{"id":"optional","type":"string","maximumLength":32,"classification":"internal"}}
                ],
                "constraints":[{{"type":"unique","fields":["code"],"when":{when}}}]
              }}}}
            }}"#
        );
        let failure = compile_json(source.as_bytes()).expect_err("invalid when fails");
        assert!(failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code));
    }
}

#[test]
fn partial_unique_ddl_is_quoted_and_deterministic_across_predicate_order() {
    let left = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
        "fields":[
          {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"ended-on","type":"date","classification":"internal"},
          {"id":"marker","type":"string","maximumLength":96,"classification":"internal"}
        ],
        "constraints":[{
          "type":"unique","fields":["code"],"activeOnly":true,
          "when":{"allOf":[
            {"field":"marker","equals":"O'Hare'); DROP TABLE registry_data.x; --"},
            {"field":"ended-on","isNull":true}
          ]}
        }]
      }}
    }"#;
    let right = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
        "fields":[
          {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"ended-on","type":"date","classification":"internal"},
          {"id":"marker","type":"string","maximumLength":96,"classification":"internal"}
        ],
        "constraints":[{
          "type":"unique","fields":["code"],"activeOnly":true,
          "when":{"allOf":[
            {"field":"ended-on","isNull":true},
            {"field":"marker","equals":"O'Hare'); DROP TABLE registry_data.x; --"}
          ]}
        }]
      }}
    }"#;

    let left = compile_json(left).expect("left order compiles");
    let right = compile_json(right).expect("right order compiles");
    assert_eq!(
        left.ddl(),
        right.ddl(),
        "equivalent predicate order keeps DDL"
    );
    assert_eq!(
        left.entities(),
        right.entities(),
        "equivalent predicate order keeps compiled Record semantics"
    );
    assert_eq!(
        left.revision(),
        right.revision(),
        "equivalent predicate order keeps the governed registry revision"
    );
    assert_eq!(left, right);
    let statement = left
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.kind == DdlStatementKind::Index)
        .expect("partial unique renders as an index");
    assert!(statement.sql.starts_with("CREATE UNIQUE INDEX "));
    assert!(statement.sql.contains(" WHERE "));
    assert!(statement
        .sql
        .contains("'O''Hare''); DROP TABLE registry_data.x; --'"));
    assert!(statement.sql.contains(" IS NULL"));
    assert!(statement.sql.ends_with("record_lifecycle = 'active'"));
}

#[test]
fn equivalent_partial_unique_extension_constraints_merge_deterministically() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
          "project":{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "modules":{"a": {"version":"1"},"b": {"version":"1"}},
          "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable","fields":[
            {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
            {"id":"ended-on","type":"date","classification":"internal"}
          ]}}
        }"#,
    )
    .expect("project parses");
    let a = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"a","version":"1","extendRecordTypes":{"entry": {"constraints":[{
          "type":"unique","fields":["code"],"activeOnly":true,"when":{"field":"ended-on","isNull":true}
        }]}}}"#,
    )
    .expect("module parses");
    let b = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"b","version":"1","extendRecordTypes":{"entry": {"constraints":[{
          "type":"unique","fields":["code"],"when":{"field":"ended-on","isNull":true},"activeOnly":true
        }]}}}"#,
    )
    .expect("module parses");

    for modules in [vec![a.clone(), b.clone()], vec![b, a]] {
        let failure = compile_project(&project, &modules, CompileProfile::Authoring)
            .expect_err("equivalent partial unique extensions are duplicates");
        assert!(failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.extension.constraint-duplicate"));
    }
}

#[test]
fn authenticated_profiles_may_process_governed_non_public_constraint_fields() {
    let source = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"constraint-processing","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable","classification":"public",
        "fields":[
          {"id":"label","type":"string","maximumLength":32,"required":true,"classification":"public"},
          {"id":"unique-field","type":"string","maximumLength":32,"required":true,"classification":"public"},
          {"id":"partial-field","type":"string","maximumLength":32,"required":true,"classification":"public"},
          {"id":"predicate-field","type":"string","maximumLength":32,"classification":"public"},
          {"id":"compare-left","type":"int64","required":true,"classification":"public"},
          {"id":"compare-right","type":"int64","required":true,"classification":"public"},
          {"id":"range-field","type":"int64","classification":"public"},
          {"id":"vocabulary-field","type":"vocabulary-code","vocabulary":"status","classification":"public"},
          {"id":"temporal-start","type":"date","required":true,"classification":"public"},
          {"id":"temporal-end","type":"date","classification":"public"},
          {"id":"temporal-scope","type":"string","maximumLength":32,"required":true,"classification":"public"}
        ],
        "temporal":{"startField":"temporal-start","endField":"temporal-end"},
        "constraints":[
          {"type":"unique","fields":["unique-field"]},
          {"type":"unique","fields":["partial-field"],"when":{"field":"predicate-field","isNull":false}},
          {"type":"compare","left":"compare-left","operator":"less-than","right":"compare-right"},
          {"type":"int-range","field":"range-field","minimum":0,"maximum":10},
          {"type":"vocabulary","field":"vocabulary-field","values":["active"]},
          {"type":"temporal-non-overlap","scopeFields":["temporal-scope"],"startField":"temporal-start","endField":"temporal-end"}
        ]
      }},
      "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":["records.read"],"default":true,"permissions":{"records":[{
          "recordType":"record","operations":["get"],"readableFields":["label"],
          "rowBoundaries": "unrestricted"
        }]}
      }},
      "vocabularies":{"status": {"values":["active","inactive"]}}
    }"#;
    let mut project =
        parse_project_json(source).expect("closed constraint processing fixture parses");
    for field_id in [
        "unique-field",
        "partial-field",
        "predicate-field",
        "compare-left",
        "compare-right",
        "range-field",
        "vocabulary-field",
        "temporal-start",
        "temporal-end",
        "temporal-scope",
    ] {
        project.entities[0]
            .fields
            .iter_mut()
            .find(|field| field.id == field_id)
            .expect("constraint field exists")
            .classification = Classification::Restricted;
    }
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("authenticated entities may process governed non-public constraint fields");
}

#[test]
fn compiled_partial_unique_constraint_keeps_closed_predicates_in_the_model() {
    let source = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"partial-unique","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable","classification":"public",
        "fields":[
          {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"public"},
          {"id":"status","type":"vocabulary-code","vocabulary":"status","classification":"public"}
        ],
        "constraints":[{
          "type":"unique","fields":["code"],
          "activeOnly":true,
          "when":{"field":"status","equals":"active"}
        }]
      }},
      "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":["entries.read"],"default":true,"permissions":{"records":[{
          "recordType":"entry","operations":["get"],"readableFields":["code","status"],"filterableFields":["status"],
          "rowBoundaries": "unrestricted"
        }]}
      }},
      "vocabularies":{"status": {"values":["active","closed"]}}
    }"#;

    let compiled = compile_json(source).expect("public partial unique compiles");
    let constraint = compiled
        .entities()
        .get("entry")
        .expect("entity compiled")
        .constraints
        .values()
        .find(|constraint| matches!(constraint, ConstraintSource::Unique { .. }))
        .expect("unique constraint compiled");
    assert!(matches!(
        constraint,
        ConstraintSource::Unique {
            active_only: true,
            when: Some(when),
            ..
        } if when == &registry_platform_predicate::PredicateExpr::Test(
            registry_platform_predicate::FieldTest {
                subject_kind: registry_platform_predicate::SubjectKind::Field,
                subject: "status".to_owned(),
                operator: registry_platform_predicate::FieldOperator::Equals(
                    registry_platform_predicate::Operand::Literal(
                        registry_platform_predicate::ScalarValue::String("active".to_owned())
                    )
                ),
            }
        )
    ));
}

#[test]
fn create_only_operation_conflict_fails_before_artifact_generation() {
    let mut project = asset_project();
    let profile = project
        .access_profiles
        .first_mut()
        .expect("fixture has an access profile");
    let grant = profile
        .permissions
        .entities
        .iter_mut()
        .find(|grant| grant.entity == "inspection-event")
        .expect("fixture grants the create-only entity");
    grant.operations.insert(Operation::Patch);

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("create-only patch is refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.access-profile.operation-unavailable"));
}

#[test]
fn every_proposal_and_statistics_bearer_401_declares_www_authenticate() {
    let facility_project = parse_project_yaml(include_bytes!(
        "../../../products/breg/examples/facility/registry.yaml"
    ))
    .expect("facility project parses");
    let facility_assets = [registry_breg::contract::ModuleAssetSource {
        module: None,
        path: "plans/correct-address.rhai".to_owned(),
        bytes: include_bytes!(
            "../../../products/breg/examples/facility/plans/correct-address.rhai"
        )
        .to_vec(),
    }];
    let facility_compiled = compile_project_with_assets(
        &facility_project,
        &[],
        &facility_assets,
        CompileProfile::Authoring,
    )
    .expect("facility project compiles");
    let stats_project = parse_project_yaml(include_bytes!(
        "../../../products/breg/fixtures/authoring-display/registry.yaml"
    ))
    .expect("authoring-display project parses");
    let stats_compiled = compile_project(&stats_project, &[], CompileProfile::Authoring)
        .expect("authoring-display project compiles");

    let mut proposal_refusals = 0usize;
    let mut statistical_refusals = 0usize;
    for compiled in [&facility_compiled, &stats_compiled] {
        let openapi = compiled
            .artifacts()
            .get("generated/openapi.json")
            .expect("OpenAPI is generated");
        let value = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
        let paths = value["paths"].as_object().expect("paths is an object");

        for (path, entry) in paths {
            if path == "/v1/review-completions" {
                continue;
            }
            for (method, operation) in entry.as_object().expect("path item is an object") {
                let Some(refusal) = operation["responses"].get("401") else {
                    continue;
                };
                let header = &refusal["headers"]["WWW-Authenticate"];
                assert_eq!(
                    header["schema"]["const"], "Bearer",
                    "{method} {path} 401 must declare WWW-Authenticate: Bearer: {refusal}"
                );
                assert!(
                    header["description"].is_string(),
                    "{method} {path} 401 WWW-Authenticate must carry its description: {header}"
                );
                if path.starts_with("/v1/proposals") || path.ends_with("/proposals") {
                    proposal_refusals += 1;
                }
                if path.starts_with("/v1/statistics") {
                    statistical_refusals += 1;
                }
            }
        }
    }
    assert!(
        proposal_refusals > 0,
        "facility fixture must exercise proposal 401 responses"
    );
    assert!(
        statistical_refusals > 0,
        "authoring-display fixture must exercise statistical 401 responses"
    );
}

#[test]
fn generated_openapi_pairs_acting_for_parameters_with_success_headers() {
    const HEADER: &str = "Registry-Acting-For";
    let expected = json!({
        "description": "Present when the request carried Registry-Acting-For and BReg bound it. It equals the request value.",
        "required": false,
        "schema": {"type": "string", "format": "uuid"}
    });
    let mut covered = BTreeSet::new();
    for example in ["guardian-for-child", "household-head"] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/examples")
            .join(example)
            .join("registry.yaml");
        let project = parse_project_yaml(&fs::read(path).unwrap()).unwrap();
        let compiled = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
        let openapi = compiled.artifacts().get("generated/openapi.json").unwrap();
        let document = parse_json_strict(&openapi.bytes).unwrap();
        for (path, item) in document["paths"].as_object().unwrap() {
            for (method, operation) in item.as_object().unwrap() {
                let accepts = operation["parameters"]
                    .as_array()
                    .is_some_and(|parameters| {
                        parameters
                            .iter()
                            .any(|p| p["in"] == "header" && p["name"] == HEADER)
                    });
                for (status, response) in operation["responses"].as_object().unwrap() {
                    let header = response["headers"].get(HEADER);
                    if accepts && status.starts_with('2') {
                        assert_eq!(header, Some(&expected), "{method} {path} {status}");
                        // Proposal routes name their operation by operationId.
                        covered.insert(
                            operation["x-registry-operation"]
                                .as_str()
                                .or_else(|| operation["operationId"].as_str())
                                .unwrap()
                                .to_owned(),
                        );
                    } else {
                        assert!(header.is_none(), "{method} {path} {status}");
                    }
                }
            }
        }
    }
    for operation in [
        "get",
        "create",
        "invoke",
        "start",
        "proposals.get",
        "proposals.list",
        "proposals.submit",
        "proposals.apply",
    ] {
        assert!(covered.contains(operation), "missing {operation} coverage");
    }
}

#[test]
fn generated_openapi_describes_the_mandate_check_even_without_a_grant() {
    let compiled = compile_json(MULTI_DATASET_PROJECT).unwrap();
    let openapi = compiled.artifacts().get("generated/openapi.json").unwrap();
    let document = parse_json_strict(&openapi.bytes).unwrap();
    let operation = &document["paths"]["/v1/mandate-checks"]["post"];
    assert_eq!(operation["operationId"], "mandate-checks.check");
    assert_eq!(operation["security"], json!([{"bearerAuth": []}]));
    assert_eq!(
        query_parameter_names(&operation["parameters"]),
        ["traceparent"]
    );
    let trace = &operation["parameters"][0];
    assert_eq!(trace["in"], "header");
    assert_eq!(trace["required"], false);
    assert!(trace["schema"].is_object());
    assert_eq!(operation["requestBody"]["required"], true);

    #[cfg(feature = "runtime")]
    {
        use registry_platform_oidc::mandate::MandateBasis;
        let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
        assert_eq!(
            schema["properties"]["basis"]["enum"],
            json!([MandateBasis::PersonContext, MandateBasis::ServiceStated])
        );
        assert_eq!(
            schema["if"]["properties"]["basis"]["const"],
            json!(MandateBasis::PersonContext)
        );
    }

    let responses = &operation["responses"];
    for body in [&operation["requestBody"], &responses["200"]] {
        assert!(body["content"]["application/json"]["schema"].is_object());
    }
    let problem = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&document["components"]["schemas"]["Problem"])
        .unwrap();
    for status in ["200", "400", "401", "403", "503"] {
        let headers = &responses[status]["headers"];
        assert_eq!(
            headers["Cache-Control"]["schema"]["const"], "no-store",
            "{status}"
        );
        assert_eq!(
            headers["traceparent"]["schema"], trace["schema"],
            "{status}"
        );
        assert!(headers.get("Registry-Acting-For").is_none());
    }
    for (status, code) in [
        (400, "request.invalid"),
        (400, "request.acting-for-invalid"),
        (400, "request.acting-for-not-applicable"),
        (400, "request.acting-for-statement-not-accepted"),
        (400, "call-context.required"),
        (400, "call-context.invalid"),
        (401, "authentication.refused"),
        (403, "profile.not-authorized"),
        (503, "service.unavailable"),
    ] {
        let media = &responses[status.to_string()]["content"]["application/problem+json"];
        assert_eq!(media["schema"]["$ref"], "#/components/schemas/Problem");
        let example = &media["examples"][code]["value"];
        assert_eq!(example["code"], code);
        assert_eq!(example["status"], status);
        assert!(
            problem.is_valid(example),
            "{code} must fit the Problem schema"
        );
    }
}

#[test]
fn generated_openapi_routes_and_physical_names_share_one_compiled_inventory() {
    let compiled = compile_project(&asset_project(), &[], CompileProfile::Authoring)
        .expect("asset fixture compiles");
    let openapi = compiled
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let value = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
    assert_eq!(
        canonicalize_json(&value).expect("OpenAPI canonicalizes"),
        openapi.bytes
    );
    let generated_compiled_operation_ids = value["paths"]
        .as_object()
        .expect("paths is an object")
        .values()
        .flat_map(|entry| entry.as_object().expect("path item is an object").values())
        .filter(|operation| {
            operation.get("x-registry-recordType").is_some()
                && operation["x-registry-operation"] != "get_many"
        })
        .map(|operation| {
            operation["operationId"]
                .as_str()
                .expect("compiled OpenAPI operation has an identifier")
        })
        .collect::<BTreeSet<_>>();
    let compiled_operation_ids = compiled
        .routes()
        .routes
        .iter()
        .map(|route| route.id.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(generated_compiled_operation_ids, compiled_operation_ids);
    // Batch reads derive from Get routes and retain their Record type and access profiles.
    let mut expected_batch_reads = std::collections::BTreeMap::new();
    for route in &compiled.routes().routes {
        if route.operation == Operation::Get {
            if let Some(collection) = route.path.strip_suffix("/{record_id}") {
                expected_batch_reads.insert(
                    (format!("{collection}:get"), "post".to_owned()),
                    json!([
                        format!("{}.many", route.id),
                        route.entity_id,
                        route.access_profiles
                    ]),
                );
            }
        }
    }
    let mut generated_batch_reads = std::collections::BTreeMap::new();
    for (path, entry) in value["paths"].as_object().unwrap() {
        for (method, operation) in entry.as_object().unwrap() {
            if operation["x-registry-operation"] == "get_many" {
                let description = operation["description"].as_str().unwrap();
                for limit in [
                    "up to 100 distinct Records",
                    "lowercase UUID with hyphens",
                    "at most 8 MiB",
                    "refused as a whole with source.unavailable",
                ] {
                    assert!(description.contains(limit), "{path}: {description}");
                }
                generated_batch_reads.insert(
                    (path.clone(), method.clone()),
                    json!([
                        operation["operationId"],
                        operation["x-registry-recordType"],
                        operation["x-registry-accessProfiles"],
                    ]),
                );
            }
        }
    }
    assert_eq!(generated_batch_reads, expected_batch_reads);
    let review_completion = &value["paths"]["/v1/review-completions"]["post"];
    assert_eq!(review_completion["operationId"], "receiveReviewCompletion");
    assert_eq!(
        review_completion["security"],
        json!([{"reviewCompletion": []}])
    );
    assert_eq!(
        value["components"]["securitySchemes"]["reviewCompletion"]["name"],
        "webhook-signature"
    );
    assert_eq!(review_completion["parameters"].as_array().unwrap().len(), 4);
    assert_eq!(
        review_completion["responses"]["401"]["headers"]["WWW-Authenticate"]["schema"]["const"],
        r#"Registry-Signature scheme="standard-webhooks", version="v1""#
    );
    assert!(review_completion["responses"].get("413").is_some());
    // Every other 401 is a bearer refusal and names its challenge.
    let bearer_refusals = value["paths"]
        .as_object()
        .expect("paths is an object")
        .iter()
        .filter(|(path, _)| path.as_str() != "/v1/review-completions")
        .flat_map(|(_, entry)| entry.as_object().expect("path item is an object").values())
        .filter_map(|operation| operation["responses"].get("401"))
        .collect::<Vec<_>>();
    assert!(!bearer_refusals.is_empty());
    for refusal in bearer_refusals {
        assert_eq!(
            refusal["headers"]["WWW-Authenticate"]["schema"]["const"], "Bearer",
            "{refusal}"
        );
    }
    assert!(review_completion.get("x-registry-recordType").is_none());
    assert_eq!(
        value["components"]["securitySchemes"]["bearerAuth"],
        json!({"type": "http", "scheme": "bearer", "bearerFormat": "JWT"})
    );
    assert_eq!(
        value["components"]["schemas"]["Problem"]["properties"]["code"]["enum"],
        json!([
            "access-profile.ambiguous",
            "acting-for.not-held",
            "acting-for.target-outside-party",
            "acting-for.transfer-refused",
            "action.evidence-failed",
            "action.guard-failed",
            "action.handler-failed",
            "action.receipt-absent",
            "action.refused",
            "attachment.content-type",
            "attachment.digest-mismatch",
            "attachment.document-type",
            "attachment.limit-reached",
            "attachment.not-allowed",
            "attachment.required",
            "attachment.slot-write-once",
            "attachment.too-large",
            "attachment.verification-pending",
            "attachment.verification-rejected",
            "authentication.refused",
            "call-context.invalid",
            "call-context.required",
            "field.rule-failed",
            "hierarchy.cycle",
            "hierarchy.move-too-large",
            "hierarchy.too-deep",
            "idempotency.expired",
            "idempotency.key-invalid",
            "idempotency.key-reused",
            "ingestion.chunk-mismatch",
            "ingestion.profile-mismatch",
            "ingestion.receipt-erased",
            "ingestion.run-blocked",
            "ingestion.run-not-open",
            "lookup.unresolved",
            "membership.validity-overlap",
            "mutation.conflict",
            "mutation.proposal-required",
            "precondition.failed",
            "precondition.required",
            "profile.not-authorized",
            "proposal.evaluation-contract-retired",
            "proposal.form-limit-reached",
            "proposal.form-undeclared",
            "proposal.message-limit-reached",
            "proposal.rejected",
            "proposal.review-result-mismatch",
            "proposal.start-authority-refused",
            "proposal.subject-changed",
            "proposal.subject-not-caller",
            "proposal.submission-expired",
            "query.cursor-invalid",
            "query.filter-required",
            "query.invalid",
            "request.access-reason-required",
            "request.acting-for-invalid",
            "request.acting-for-not-applicable",
            "request.acting-for-statement-not-accepted",
            "request.acting-for-statement-required",
            "request.invalid",
            "request.timeout",
            "resource.not-found",
            "runtime.field-encryption.unavailable",
            "runtime.not-ready",
            "service.unavailable",
            "source.unavailable",
            "statistical-dataset.domain-violation",
            "statistical-dataset.release-refused",
            "statistical-dataset.version-conflict",
            "statistical-dataset.version-withdrawn",
            "statistics.table-not-published",
            "unsupported.media-type",
            "write.outside-boundary"
        ])
    );
    assert_eq!(
        value["components"]["schemas"]["Problem"]["required"],
        json!(["type", "title", "status", "detail", "code", "traceId"])
    );
    assert_eq!(
        value["components"]["schemas"]["Problem"]["properties"]["traceId"]["pattern"],
        "^[0-9a-f]{32}$"
    );

    let list = &value["paths"]["/v1/records/assets"]["get"];
    assert_eq!(list["security"], json!([{"bearerAuth": []}]));
    assert!(list["responses"]["200"]["headers"]
        .get("traceparent")
        .is_some());
    assert!(
        list["responses"]["200"]["content"]["application/json"]["schema"]["required"]
            .as_array()
            .expect("list response required members")
            .contains(&json!("pageInfo"))
    );
    assert!(
        list["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
            .get("count")
            .is_some()
    );
    assert!(
        list["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
            .get("totalCount")
            .is_none()
    );
    assert_eq!(
        list["x-registry-queryProfiles"]["asset-operator"]["selectableProperties"],
        json!(["assetClass", "assetCode", "label"])
    );
    assert_eq!(
        list["x-registry-queryProfiles"]["site-planner"]["selectableProperties"],
        json!(["assetCode", "label"])
    );
    assert!(list["x-registry-queryProfiles"]["asset-operator"]["filterableProperties"].is_array());

    let detail = &value["paths"]["/v1/records/assets/{record_id}"]["get"];
    assert_eq!(
        query_parameter_names(&detail["parameters"]),
        [
            "$select",
            "Accept",
            "accessProfile",
            "record_id",
            "traceparent"
        ]
    );
    assert!(detail["responses"]["200"]["headers"].get("ETag").is_some());
    assert!(detail["responses"]["200"]["headers"]
        .get("traceparent")
        .is_some());
    assert!(detail["responses"]["504"]["headers"]
        .get("traceparent")
        .is_some());
    assert_eq!(
        detail["responses"]["504"]["content"]["application/problem+json"]["examples"]
            ["request.timeout"]["value"]["traceId"],
        "11111111111111111111111111111111"
    );
    assert_eq!(
        detail["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["data"],
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["recordId", "revisionId", "domainData"],
            "properties": {
                "recordId": {"type": "string", "format": "uuid"},
                "revisionId": {"type": "string", "pattern": "^[1-9][0-9]*$"},
                "domainData": {"type":"object","additionalProperties":false,"properties":value["components"]["schemas"]["asset-item"]["properties"].clone()}
            }
        })
    );

    let create = &value["paths"]["/v1/records/assets"]["post"];
    assert_eq!(
        query_parameter_names(&create["parameters"]),
        ["Accept", "Idempotency-Key", "accessProfile", "traceparent"]
    );
    assert!(create["responses"]["201"]["headers"].get("ETag").is_some());
    assert!(create["responses"]["201"]["headers"]
        .get("Location")
        .is_some());
    assert!(create["responses"]["201"]["headers"]
        .get("traceparent")
        .is_some());
    assert_eq!(
        create["requestBody"]["content"]["application/json"]["schema"]["properties"]["data"],
        json!({"$ref": "#/components/schemas/asset-item-create-input"})
    );

    let patch = &value["paths"]["/v1/records/assets/{record_id}"]["patch"];
    assert_eq!(
        query_parameter_names(&patch["parameters"]),
        [
            "Accept",
            "Idempotency-Key",
            "If-Match",
            "accessProfile",
            "record_id",
            "traceparent"
        ]
    );
    let schema = &patch["requestBody"]["content"]["application/json-patch+json"]["schema"];
    let branches = schema["items"]["oneOf"]
        .as_array()
        .expect("patch operation branches");
    assert!(branches
        .iter()
        .any(|branch| branch["properties"]["op"]["const"] == "replace"));
    for branch in branches {
        let paths = branch["properties"]["path"]["enum"]
            .as_array()
            .expect("bounded paths");
        assert!(!paths.is_empty());
        assert!(paths
            .iter()
            .all(|path| path.as_str().unwrap().starts_with("/data/")));
    }
    assert_eq!(schema["not"]["items"]["properties"]["op"]["const"], "test");
    assert!(patch["responses"]["428"]["headers"]
        .get("traceparent")
        .is_some());
    assert!(
        patch["responses"]["428"]["content"]["application/problem+json"]["schema"]
            .get("$ref")
            .is_some()
    );

    for names in compiled.physical_names().entities.values() {
        let all = std::iter::once(&names.table)
            .chain(names.fields.values())
            .chain(names.constraints.values())
            .chain(names.indexes.values())
            .chain(names.policies.values());
        for name in all {
            assert!(name.len() <= 63);
            assert!(name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'));
        }
    }
}

#[test]
fn generated_openapi_separates_security_and_mutation_input_from_read_schema() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"business-contract","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"business-record": {"primaryDataset":"test-dataset","route":"business-records","mutationMode":"mutable","classification":"public",
            "fields":[
              {"id":"code","type":"string","required":true,"maximumLength":32,"classification":"public"},
              {"id":"business-note","apiName":"businessNote","type":"string","maximumLength":80,"classification":"public"},
              {"id":"draft-note","apiName":"draftNote","type":"string","maximumLength":80,"classification":"internal"}
            ]
          }},
          "accessProfiles":{"public": {
            "default":true,
            "principalClaim":"registry_principal",
            "requiredScopes":["records.read"],
            "permissions":{"records":[{
              "recordType":"business-record",
              "operations":["get","list"],
              "readableFields":["code","business-note"],
              "rowBoundaries": "unrestricted"
            }]}
          },"business": {
            "principalClaim":"registry_principal",
            "requiredScopes":["records:write"],
            "requiredPurposes":["business"],
            "permissions":{"records":[{
              "recordType":"business-record",
              "operations":["create","get"],
              "readableFields":["code","business-note"],
              "writableFields":["code","draft-note"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("business contract compiles");
    let openapi = compiled
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let openapi = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");

    assert_eq!(
        openapi["paths"]["/v1/records/business-records/{record_id}"]["get"]["security"],
        json!([{"bearerAuth": []}])
    );
    assert_eq!(
        openapi["paths"]["/v1/records/business-records"]["post"]["security"],
        json!([{"bearerAuth": []}])
    );
    assert_eq!(
        openapi["paths"]["/v1/records/business-records"]["post"]["requestBody"]["content"]
            ["application/json"]["schema"]["properties"]["data"],
        json!({"$ref": "#/components/schemas/business-record-create-input"})
    );
    assert_eq!(
        openapi["paths"]["/v1/records/business-records"]["post"]["responses"]["201"]["content"]
            ["application/json"]["schema"]["properties"]["data"],
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["recordId", "revisionId", "domainData"],
            "properties": {
                "recordId": {"type": "string", "format": "uuid"},
                "revisionId": {"type": "string", "pattern": "^[1-9][0-9]*$"},
                "domainData": {"$ref": "#/components/schemas/business-record"}
            }
        })
    );
    assert_eq!(
        openapi["components"]["schemas"]["business-record-create-input"]["properties"],
        json!({
            "code": {"type": "string", "minLength": 0, "maxLength": 32},
            "draftNote": {"anyOf": [{"type": "string", "minLength": 0, "maxLength": 80}, {"type": "null"}]}
        })
    );
    assert_eq!(
        openapi["components"]["schemas"]["business-record-create-input"]["required"],
        json!(["code"])
    );
    assert!(
        openapi["components"]["schemas"]["business-record"]["properties"]
            .get("businessNote")
            .is_some()
    );
    assert_ne!(
        openapi["components"]["schemas"]["business-record-create-input"]["properties"],
        openapi["components"]["schemas"]["business-record"]["properties"]
    );
}

#[test]
fn entity_schema_uses_compiled_api_names_and_preserves_field_contracts() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"logical-schema","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable",
            "fields":[
              {"id":"household-code","type":"string","required":true,"maximumLength":64,"classification":"restricted"},
              {"id":"household-kind-code","apiName":"householdKind","type":"vocabulary-code","vocabulary":"household-kind","required":true,"classification":"restricted"},
              {"id":"case-note","apiName":"caseNoteText","type":"text","maximumLength":200,"classification":"restricted"}
            ]
          }},
          "vocabularies":{"household-kind": {"values":["single","extended"]}}
        }"#,
    )
    .expect("logical field names compile");
    let artifact = compiled
        .artifacts()
        .get("generated/schemas/household.schema.json")
        .expect("entity schema is generated");
    let schema: Value = parse_json_strict(&artifact.bytes).expect("entity schema is strict JSON");

    assert_eq!(
        schema["properties"],
        json!({
            "caseNoteText": {"anyOf": [{"type": "string", "maxLength": 200}, {"type": "null"}]},
            "householdCode": {"type": "string", "minLength": 0, "maxLength": 64},
            "householdKind": {
                "type": "string",
                "enum": ["single", "extended"],
                "x-registry-vocabulary": "household-kind"
            }
        })
    );
    assert_eq!(
        schema["required"],
        json!(["householdCode", "householdKind"])
    );
    for internal_id in ["household-code", "household-kind-code", "case-note"] {
        assert!(schema["properties"].get(internal_id).is_none());
    }
}

#[test]
fn compiled_metadata_inventory_is_bijective_canonical_schema_bound_and_deterministic() {
    let first = compile_project(&asset_project(), &[], CompileProfile::Authoring)
        .expect("asset fixture compiles");
    let second = compile_project(&asset_project(), &[], CompileProfile::Authoring)
        .expect("asset fixture compiles twice");

    assert_eq!(first.metadata(), second.metadata());
    let expected_route_profiles = first
        .routes()
        .routes
        .iter()
        .flat_map(|route| {
            route
                .access_profiles
                .iter()
                .map(move |profile| (route.id.clone(), profile.clone()))
        })
        .collect::<BTreeSet<_>>();
    let actual_route_profiles = first
        .metadata()
        .entities
        .iter()
        .flat_map(|entity| {
            entity
                .entries
                .iter()
                .map(|entry| (entry.route_id.clone(), entry.access_profile.clone()))
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        actual_route_profiles, expected_route_profiles,
        "metadata entries must be in bijection with compiled route/profile pairs"
    );

    for metadata_entity in &first.metadata().entities {
        let entity = first
            .entities()
            .get(&metadata_entity.id)
            .expect("metadata entity refers to a compiled entity");
        assert_eq!(metadata_entity.route, entity.route);
        assert_eq!(
            metadata_entity.schema_path,
            format!("/v1/schemas/{}", metadata_entity.id)
        );
        assert!(first
            .artifacts()
            .get(&format!(
                "generated/schemas/{}.schema.json",
                metadata_entity.id
            ))
            .is_some());
        for entry in &metadata_entity.entries {
            let route = first
                .routes()
                .routes
                .iter()
                .find(|route| route.id == entry.route_id)
                .expect("metadata route id refers to a compiled route");
            assert_eq!(route.entity_id, metadata_entity.id);
            assert_eq!(route.operation, entry.operation);
            assert!(route.access_profiles.contains(&entry.access_profile));
            let profile = entity
                .access_profiles
                .get(&entry.access_profile)
                .expect("metadata access profile refers to a compiled profile");
            assert!(entry.readable_fields.is_subset(&profile.readable_fields));
        }
    }

    for path in [
        "compiled/metadata-inventory.json",
        REGISTRY_METADATA_ARTIFACT_PATH,
    ] {
        let first_artifact = first
            .artifacts()
            .get(path)
            .expect("metadata artifact exists");
        let second_artifact = second
            .artifacts()
            .get(path)
            .expect("metadata artifact exists on recompilation");
        assert_eq!(first_artifact.bytes, second_artifact.bytes);
        let value = parse_json_strict(&first_artifact.bytes).expect("metadata is strict JSON");
        assert_eq!(
            canonicalize_json(&value).expect("metadata canonicalizes"),
            first_artifact.bytes
        );
        assert!(value.get("revision").is_none());
        let parsed: CompiledMetadataInventory =
            serde_json::from_value(value).expect("metadata artifact has the typed schema");
        assert_eq!(&parsed, first.metadata());
    }
}

#[test]
fn compiler_produces_both_revision_routes_when_explicitly_configured() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"revision-surface","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"create-only","classification":"internal",
            "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}]
          }},
          "accessProfiles":{"auditor": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"entry","operations":["revisions"],"revisionAccess":true,"readableFields":["code"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("explicit authenticated revision access compiles");
    let routes = compiled
        .routes()
        .routes
        .iter()
        .filter(|route| route.operation == Operation::Revisions)
        .collect::<Vec<_>>();
    assert_eq!(routes.len(), 2);
    let list = routes
        .iter()
        .find(|route| route.revision_kind == Some(CompiledRevisionKind::List))
        .expect("revision list route exists");
    assert_eq!(list.id, "records.entry.revisions.list");
    assert_eq!(list.path, "/v1/records/entries/{record_id}/revisions");
    assert_eq!(list.maximum_records, Some(MAX_REVISION_HISTORY_RECORDS));
    let detail = routes
        .iter()
        .find(|route| route.revision_kind == Some(CompiledRevisionKind::Detail))
        .expect("revision detail route exists");
    assert_eq!(detail.id, "records.entry.revisions.detail");
    assert_eq!(
        detail.path,
        "/v1/records/entries/{record_id}/revisions/{revision}"
    );
    assert_eq!(detail.maximum_records, Some(1));

    let openapi = compiled
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let openapi = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
    assert_eq!(
        openapi["paths"]["/v1/records/entries/{record_id}/revisions"]["get"]["operationId"],
        "records.entry.revisions.list"
    );
    assert_eq!(
        openapi["paths"]["/v1/records/entries/{record_id}/revisions/{revision}"]["get"]
            ["operationId"],
        "records.entry.revisions.detail"
    );
    assert_eq!(
        query_parameter_names(
            &openapi["paths"]["/v1/records/entries/{record_id}/revisions"]["get"]["parameters"]
        ),
        ["Accept", "accessProfile", "record_id", "traceparent"]
    );
    let revision_list_schema = &openapi["paths"]["/v1/records/entries/{record_id}/revisions"]
        ["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["items"]
        ["items"];
    assert_eq!(
        revision_list_schema["properties"]["mutationKind"]["enum"],
        json!(["create", "patch", "tombstone", "migration"])
    );
    assert!(revision_list_schema["properties"]
        .as_object()
        .expect("revision item properties render")
        .get("changeContext")
        .is_none());
    let revision_detail_schema = &openapi["paths"]
        ["/v1/records/entries/{record_id}/revisions/{revision}"]["get"]["responses"]["200"]
        ["content"]["application/json"]["schema"]["properties"]["data"];
    assert_eq!(
        revision_detail_schema["properties"]["mutationKind"]["enum"],
        json!(["create", "patch", "tombstone", "migration"])
    );
    assert!(revision_detail_schema["properties"]
        .as_object()
        .expect("revision detail properties render")
        .get("changeContext")
        .is_none());
}

#[test]
fn compiler_omits_revision_routes_when_not_configured_or_revision_access_is_false() {
    for (operations, revision_access) in [(r#"["get"]"#, "false"), (r#"["revisions"]"#, "false")] {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"revision-surface","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"entry":{{"primaryDataset":"test-dataset","route":"entries","mutationMode":"create-only","classification":"public",
                "fields":[{{"id":"code","type":"string","maximumLength":32,"classification":"public"}}]
              }}}},
              "accessProfiles":{{"reader":{{"default":true,"principalClaim":"principal","requiredScopes":["entries.read"],"permissions":{{"records":[{{
                  "rowBoundaries": "unrestricted", "recordType":"entry","operations":{operations},"revisionAccess":{revision_access},"readableFields":["code"]
                }}]}}
              }}}}
            }}"#
        );
        let compiled = compile_json(source.as_bytes()).expect("fixture compiles");
        assert!(compiled
            .routes()
            .routes
            .iter()
            .all(|route| route.operation != Operation::Revisions));
        let openapi = compiled
            .artifacts()
            .get("generated/openapi.json")
            .expect("OpenAPI is generated");
        let openapi = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
        assert!(openapi["paths"]
            .as_object()
            .expect("paths object")
            .keys()
            .all(|path| !path.contains("revisions")));
    }
}

#[test]
fn unresolved_reference_is_value_free_and_fails_before_ddl() {
    let mut project = asset_project();
    let field = project
        .entities
        .iter_mut()
        .find(|entity| entity.id == "inspection-event")
        .and_then(|entity| entity.fields.iter_mut().find(|field| field.id == "asset"))
        .expect("reference field exists");
    if let registry_breg::contract::FieldTypeSource::Reference { target, .. } =
        &mut field.field_type
    {
        *target = "classified-target-name".to_owned();
    } else {
        panic!("fixture field is a reference");
    }
    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("unresolved reference fails compilation");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.field.reference-target-unknown"));
    assert!(!serde_json::to_string(&failure)
        .expect("diagnostics serialize")
        .contains("classified-target-name"));
}

#[test]
fn additive_module_conflicts_fail_instead_of_using_input_precedence() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "modules":{"core": {"version":"1"},"a": {"version":"1"},"b": {"version":"1"}},
          "recordTypes":{"object": {"primaryDataset":"test-dataset","route":"objects","mutationMode":"mutable","fields":[
            {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
          ]}},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"object","operations":["get"],"readableFields":["code"], "rowBoundaries": "unrestricted"}]}}}
        }"#,
    )
    .expect("project parses");
    let a = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"a","version":"1","dependencies":["core"],"extendRecordTypes":{"object": {"fields":[{"id":"collision","type":"boolean","classification":"internal"}]}}}"#,
    )
    .expect("module parses");
    let b = parse_module_json(
        br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"b","version":"1","dependencies":["core"],"extendRecordTypes":{"object": {"fields":[{"id":"collision","type":"int64","classification":"internal"}]}}}"#,
    )
    .expect("module parses");
    for modules in [vec![a.clone(), b.clone()], vec![b.clone(), a.clone()]] {
        let failure = compile_project(&project, &modules, CompileProfile::Authoring)
            .expect_err("conflicting additive extensions fail");
        assert!(failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.extension.field-duplicate"));
    }
}

#[test]
fn operation_ids_preserve_distinct_valid_entity_ids_without_collisions() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{
            "case-file": {"primaryDataset":"test-dataset","route":"case-files","mutationMode":"create-only","fields":[
              {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
            ]},
            "case_file_record": {"primaryDataset":"test-dataset","route":"case_file_records","mutationMode":"create-only","fields":[
              {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
            ]}
          },
          "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
            "records":[
              {"recordType":"case-file","operations":["get"],"readableFields":["code"], "rowBoundaries": "unrestricted"},
              {"recordType":"case_file_record","operations":["get"],"readableFields":["code"], "rowBoundaries": "unrestricted"}
            ]
          }}}
        }"#,
    )
    .expect("project parses");
    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("both valid entity identifiers compile");
    let operation_ids: Vec<_> = compiled
        .routes()
        .routes
        .iter()
        .map(|route| route.id.as_str())
        .collect();
    let unique: std::collections::BTreeSet<_> = operation_ids.iter().copied().collect();

    assert_eq!(unique.len(), operation_ids.len());
    assert!(unique.contains("records.case-file.get"));
    assert!(unique.contains("records.case_file_record.get"));
}

#[test]
fn separator_equivalent_entity_ids_are_refused_while_reading() {
    let failure = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{
            "case-file": {"primaryDataset":"test-dataset","route":"case-files","mutationMode":"create-only","fields":[
              {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
            ]},
            "case_file": {"primaryDataset":"test-dataset","route":"case_files","mutationMode":"create-only","fields":[
              {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
            ]}
          },
          "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
            "records":[
              {"recordType":"case-file","operations":["get"],"readableFields":["code"], "rowBoundaries": "unrestricted"},
              {"recordType":"case_file","operations":["get"],"readableFields":["code"], "rowBoundaries": "unrestricted"}
            ]
          }}}
        }"#,
    )
    .expect_err("separator-equivalent record type identifiers are refused during reading");

    let [diagnostic] = failure.diagnostics() else {
        panic!("one identifier collision is reported: {failure:?}");
    };
    assert_eq!(diagnostic.code, "breg.record-type.id-collision");
    assert_eq!(diagnostic.path, "project.recordTypes.case_file");
    assert!(diagnostic.message.contains("`case-file`"));
    assert!(diagnostic.message.contains("`case_file`"));
}

#[test]
fn temporal_non_overlap_refuses_a_nullable_scope_field() {
    let mut project = asset_project();
    let scope = project
        .entities
        .iter_mut()
        .find(|entity| entity.id == "asset-placement")
        .and_then(|entity| entity.fields.iter_mut().find(|field| field.id == "asset"))
        .expect("temporal scope field exists");
    scope.required = false;

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("nullable temporal scope is refused before DDL generation");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.constraint.temporal-scope-nullable")
        .expect("nullable temporal scope has a stable diagnostic");
    assert_eq!(
        diagnostic.path,
        "recordTypes[id=asset-placement].constraints[].scopeFields"
    );
    assert!(!diagnostic.message.contains("asset-placement"));
}

#[test]
fn temporal_non_overlap_refuses_structured_and_crs84_point_scope_fields() {
    let unsupported = [
        FieldTypeSource::Structured {
            max_bytes: 128,
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "scope-canary": {"type": "string"}
                }
            }),
        },
        FieldTypeSource::Crs84Point {
            precision: 4,
            bbox: None,
        },
    ];

    for field_type in unsupported {
        let mut project = asset_project();
        let scope = project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "asset-placement")
            .and_then(|entity| entity.fields.iter_mut().find(|field| field.id == "asset"))
            .expect("temporal scope field exists");
        scope.field_type = field_type;

        let failure = compile_project(&project, &[], CompileProfile::Authoring)
            .expect_err("jsonb temporal scopes are refused before DDL generation");
        let diagnostics = failure
            .diagnostics()
            .iter()
            .filter(|diagnostic| {
                diagnostic.code == "breg.constraint.temporal-scope-type-unsupported"
            })
            .collect::<Vec<_>>();
        assert_eq!(diagnostics.len(), 1);
        let diagnostic = diagnostics[0];
        assert_eq!(
            diagnostic.path,
            "recordTypes[id=asset-placement].constraints[].scopeFields"
        );
        assert_eq!(
            diagnostic.message,
            "a temporal non-overlap scope field must use a supported scalar type"
        );
        for value in ["asset-placement", "asset-item", "scope-canary"] {
            assert!(!diagnostic.message.contains(value));
        }
    }
}

#[test]
fn temporal_non_overlap_accepts_every_btree_gist_equality_scalar_scope_type() {
    let supported = [
        FieldTypeSource::Boolean,
        FieldTypeSource::String {
            min_length: 0,
            max_length: 32,
        },
        FieldTypeSource::Text { max_length: 32 },
        FieldTypeSource::Int64,
        FieldTypeSource::Decimal {
            precision: 8,
            scale: 2,
            minimum: None,
            maximum: None,
        },
        FieldTypeSource::Date,
        FieldTypeSource::Timestamp,
        FieldTypeSource::Uuid,
        FieldTypeSource::VocabularyCode {
            vocabulary: "asset-classification".to_owned(),
            values: Vec::new(),
        },
        FieldTypeSource::Reference {
            target: "asset-item".to_owned(),
            on_delete: ReferenceDelete::Restrict,
        },
    ];

    for field_type in supported {
        let mut project = asset_project();
        let scope = project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "asset-placement")
            .and_then(|entity| entity.fields.iter_mut().find(|field| field.id == "asset"))
            .expect("temporal scope field exists");
        scope.field_type = field_type;

        let compiled = compile_project(&project, &[], CompileProfile::Authoring)
            .expect("every btree_gist equality scalar compiles as a temporal scope");
        assert!(compiled.ddl().script().contains("EXCLUDE USING gist"));
    }
}

#[test]
fn compiled_query_inventory_is_profile_scoped_bounded_and_temporal() {
    let mut project = asset_project();
    let grant = project
        .access_profiles
        .first_mut()
        .expect("fixture has an access profile")
        .permissions
        .entities
        .iter_mut()
        .find(|grant| grant.entity == "asset-placement")
        .expect("fixture grants placement access");
    grant.filterable_fields = ["asset".to_owned(), "valid-from".to_owned()]
        .into_iter()
        .collect();
    grant.sortable_fields = ["valid-from".to_owned()].into_iter().collect();

    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("temporal list fixture compiles");
    let temporal = compiled
        .entities()
        .get("asset-placement")
        .expect("placement entity compiled")
        .temporal
        .as_ref()
        .expect("temporal declaration is preserved in the compiled model");
    assert_eq!(temporal.start_field, "valid-from");
    assert_eq!(temporal.end_field, "valid-to");

    let operations = &compiled.queries().operations;
    let route = compiled
        .routes()
        .routes
        .iter()
        .find(|route| route.id == "records.asset-placement.list")
        .expect("base list route is compiled");
    assert_eq!(route.path, "/v1/records/placements");
    assert_eq!(route.query_kind, Some(CompiledQueryKind::List));
    let current_route = compiled
        .routes()
        .routes
        .iter()
        .find(|route| route.id == "records.asset-placement.current")
        .expect("current temporal route is compiled");
    assert_eq!(current_route.path, "/v1/records/placements:current");
    assert_eq!(current_route.query_kind, Some(CompiledQueryKind::Current));
    let as_of_route = compiled
        .routes()
        .routes
        .iter()
        .find(|route| route.id == "records.asset-placement.as-of")
        .expect("as-of temporal route is compiled");
    assert_eq!(as_of_route.path, "/v1/records/placements:as-of");
    assert_eq!(as_of_route.query_kind, Some(CompiledQueryKind::AsOf));
    assert!(compiled.routes().routes.iter().all(|route| {
        !matches!(
            route.entity_id.as_str(),
            "asset-item" | "asset-site" | "inspection-event"
        ) || route.query_kind != Some(CompiledQueryKind::Current)
            && route.query_kind != Some(CompiledQueryKind::AsOf)
    }));

    let base = operations
        .iter()
        .find(|operation| operation.id == "records.asset-placement.asset-operator.list")
        .expect("base list query is compiled");
    assert_eq!(base.kind, CompiledQueryKind::List);
    assert_eq!(base.route_id, "records.asset-placement.list");
    assert_eq!(base.profile_id, "asset-operator");
    assert_eq!(base.max_page_size, 100);
    assert_eq!(base.stable_tie_breaker, "record_id");
    assert_eq!(
        base.projection_fields,
        ["asset", "site", "valid-from", "valid-to"]
    );
    assert!(base.temporal.is_none());
    assert_eq!(base.sort_fields.len(), 1);
    assert_eq!(base.sort_fields[0].field, "valid-from");
    assert_eq!(
        base.sort_fields[0].directions,
        [CompiledQuerySortDirection::Asc]
    );
    let valid_from_filter = base
        .filter_fields
        .iter()
        .find(|field| field.field == "valid-from")
        .expect("configured date filter is present");
    assert!(valid_from_filter
        .operators
        .contains(&CompiledQueryFilterOperator::Range));
    let asset_filter = base
        .filter_fields
        .iter()
        .find(|field| field.field == "asset")
        .expect("configured reference filter is present");
    assert!(asset_filter
        .operators
        .contains(&CompiledQueryFilterOperator::Equals));
    assert!(!asset_filter
        .operators
        .contains(&CompiledQueryFilterOperator::Prefix));

    let current = operations
        .iter()
        .find(|operation| operation.id == "records.asset-placement.asset-operator.current")
        .expect("current temporal query is compiled");
    let as_of = operations
        .iter()
        .find(|operation| operation.id == "records.asset-placement.asset-operator.as-of")
        .expect("as-of temporal query is compiled");
    assert_eq!(current.kind, CompiledQueryKind::Current);
    assert_eq!(as_of.kind, CompiledQueryKind::AsOf);
    assert_eq!(current.route_id, "records.asset-placement.current");
    assert_eq!(as_of.route_id, "records.asset-placement.as-of");
    for operation in [current, as_of] {
        let binding = operation
            .temporal
            .as_ref()
            .expect("temporal query carries a fixed temporal binding");
        assert_eq!(binding.start_field, "valid-from");
        assert_eq!(binding.end_field, "valid-to");
        assert_eq!(
            binding.semantics,
            CompiledQueryTemporalSemantics::StartInclusiveEndExclusive
        );
    }

    assert!(compiled
        .artifacts()
        .get("compiled/query-inventory.json")
        .is_some());
    let effective = compiled
        .artifacts()
        .get("compiled/effective-model.json")
        .expect("effective model generated");
    let value = parse_json_strict(&effective.bytes).expect("effective model is strict JSON");
    assert_eq!(
        value["queryInventory"]["operations"]
            .as_array()
            .expect("query operations are rendered")
            .len(),
        compiled.queries().operations.len()
    );
    let openapi = compiled
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let openapi = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
    assert_eq!(
        openapi["paths"]["/v1/records/placements"]["get"]["x-registry-queryKind"],
        "list"
    );
    assert_eq!(
        openapi["paths"]["/v1/records/placements:current"]["get"]["x-registry-queryKind"],
        "current"
    );
    assert_eq!(
        openapi["paths"]["/v1/records/placements:as-of"]["get"]["x-registry-queryKind"],
        "as-of"
    );
    assert!(
        openapi["paths"]["/v1/records/placements:as-of"]["get"]["x-registry-queryProfiles"]
            ["asset-operator"]["temporal"]
            .get("scopeProperties")
            .is_none()
    );
    let list_parameter_names =
        query_parameter_names(&openapi["paths"]["/v1/records/placements"]["get"]["parameters"]);
    assert_eq!(
        list_parameter_names,
        [
            "$count",
            "$filter",
            "$orderby",
            "$select",
            "Accept",
            "accessProfile",
            "cursor",
            "limit",
            "traceparent",
        ]
    );
    let as_of_parameter_names = query_parameter_names(
        &openapi["paths"]["/v1/records/placements:as-of"]["get"]["parameters"],
    );
    assert_eq!(
        as_of_parameter_names,
        [
            "$count",
            "$filter",
            "$orderby",
            "$select",
            "Accept",
            "accessProfile",
            "asOf",
            "cursor",
            "limit",
            "traceparent",
        ]
    );
    let as_of_parameters = openapi["paths"]["/v1/records/placements:as-of"]["get"]["parameters"]
        .as_array()
        .expect("as-of parameters are rendered");
    let as_of = as_of_parameters
        .iter()
        .find(|parameter| parameter["name"] == "asOf")
        .expect("asOf parameter is rendered");
    assert_eq!(as_of["required"], false);
    assert_eq!(as_of["schema"], json!({"type": "string", "format": "date"}));
    let as_of_description = as_of["description"].as_str().expect("asOf query guidance");
    assert!(as_of_description.contains("Required on the first page"));
    assert!(as_of_description.contains("only cursor and the applicable access profile"));
    let page_size = as_of_parameters
        .iter()
        .find(|parameter| parameter["name"] == "limit")
        .expect("limit parameter is rendered");
    assert_eq!(
        page_size["schema"],
        json!({"type": "integer", "minimum": 1, "maximum": 100})
    );
    for path in [
        "/v1/records/placements",
        "/v1/records/placements:current",
        "/v1/records/placements:as-of",
    ] {
        let operation = &openapi["paths"][path]["get"];
        let cursor_parameter = operation["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|parameter| parameter["name"] == "cursor")
            .expect("continuation query parameter is rendered");
        assert_eq!(
            cursor_parameter["schema"]["maxLength"],
            registry_breg::query::MAX_CURSOR_TOKEN_BYTES
        );
        for media in ["application/json", "application/ld+json"] {
            let response_cursor = &operation["responses"]["200"]["content"][media]["schema"]
                ["properties"]["pageInfo"]["properties"]["nextCursor"];
            assert_eq!(
                response_cursor["maxLength"],
                registry_breg::query::MAX_CURSOR_TOKEN_BYTES
            );
        }
    }
    assert!(compiled.ddl().statements.iter().any(|statement| {
        statement.id == "entity.asset-placement.constraint.temporal-order"
            && statement.sql.contains(" IS NULL OR ")
            && statement.sql.contains(" < ")
    }));
    assert!(compiled.ddl().statements.iter().any(|statement| {
        statement
            .id
            .starts_with("entity.asset-placement.constraint.temporal-non-overlap-")
            && statement.sql.starts_with("ALTER TABLE registry_data.")
            && statement.sql.contains("EXCLUDE USING gist")
            && statement.sql.contains("DEFERRABLE INITIALLY IMMEDIATE")
    }));
}

#[test]
fn temporal_validity_compiles_without_non_overlap_constraint() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"temporal-open","version":"1","defaultLanguage":"en","timezone":"UTC","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"membership": {"primaryDataset":"test-dataset","route":"memberships","mutationMode":"mutable","classification":"internal",
            "fields":[
              {"id":"person","type":"string","maximumLength":32,"required":true,"classification":"internal"},
              {"id":"role","type":"string","maximumLength":32,"required":true,"classification":"internal"},
              {"id":"valid-from","type":"date","required":true,"classification":"internal"},
              {"id":"valid-to","type":"date","classification":"internal"}
            ],
            "temporal":{"startField":"valid-from","endField":"valid-to"}
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"membership","operations":["list"],
              "readableFields":["person","role","valid-from","valid-to"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("temporal validity does not require non-overlap");
    let entity = &compiled.entities()["membership"];
    assert!(entity.constraints.is_empty());
    assert!(entity.temporal.is_some(), "temporal metadata is compiled");
    assert!(compiled.ddl().statements.iter().any(|statement| {
        statement.id == "entity.membership.constraint.temporal-order"
            && statement.sql.contains(" IS NULL OR ")
            && statement.sql.contains(" < ")
            && !statement.sql.contains("DEFERRABLE")
    }));
    assert!(compiled.ddl().statements.iter().all(|statement| {
        !statement.id.contains("temporal-non-overlap")
            && !statement.sql.contains("EXCLUDE USING gist")
    }));
}

#[test]
fn temporal_scope_fields_predecessor_spelling_is_refused() {
    let failure = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"temporal-bridge","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"membership": {"primaryDataset":"test-dataset","route":"memberships","mutationMode":"mutable","classification":"internal",
            "fields":[
              {"id":"person","type":"string","maximumLength":32,"required":true,"classification":"internal"},
              {"id":"household","type":"string","maximumLength":32,"required":true,"classification":"internal"},
              {"id":"valid-from","type":"date","required":true,"classification":"internal"},
              {"id":"valid-to","type":"date","classification":"internal"}
            ],
            "temporal":{"startField":"valid-from","endField":"valid-to","scopeFields":["person"]},
            "constraints":[
              {"type":"temporal-non-overlap","scopeFields":["household"],"startField":"valid-from","endField":"valid-to"}
            ]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"membership","operations":["list"],
              "readableFields":["person","household","valid-from","valid-to"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect_err("temporal scopeFields is no longer an authoring member");
    assert!(failure.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "config.unknown-key"
            && diagnostic.path.ends_with(".temporal.scopeFields")
    }));
}

#[test]
fn snapshot_operation_is_authenticated_stored_field_history_contract() {
    let project = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"snapshot-demo","version":"1","defaultLanguage":"en","timezone":"UTC","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable","classification":"internal",
        "fields":[
          {"id":"household-code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"administrative-area","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"valid-from","type":"date","required":true,"classification":"internal"},
          {"id":"valid-to","type":"date","classification":"internal"}
        ],
        "temporal":{"startField":"valid-from","endField":"valid-to"},
        "derived":[{
          "id":"rollup","sql":"sql/household-rollup.sql","key":"id",
          "fields":[{"id":"member-count","type":"int64","classification":"restricted"}]
        }]
      }},
      "accessProfiles":{"historian": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
          "recordType":"household","operations":["list","snapshot","revisions"],"revisionAccess":true,
          "readableFields":["household-code","administrative-area","valid-from","valid-to","member-count"],
          "filterableFields":["administrative-area","member-count"],
          "sortableFields":["member-count"],
          "allowCount":true,
          "provenanceFields":["kind","reasonCode","sourceReferences"],
          "rowBoundaries": "unrestricted"
        }]}
      }}
    }"#;
    let sql = "SELECT h.id AS id, 1::bigint AS member_count FROM registry_source.household h";
    let compiled = compile_json_with_assets(
        project,
        vec![derived_sql_asset("sql/household-rollup.sql", sql)],
    )
    .expect("snapshot profile with live derived fields compiles");

    let route = compiled
        .routes()
        .routes
        .iter()
        .find(|route| route.operation == Operation::Snapshot)
        .expect("snapshot route is compiled");
    assert_eq!(route.id, "records.household.snapshot");
    assert_eq!(route.path, "/v1/records/households:snapshot");
    assert_eq!(route.query_kind, Some(CompiledQueryKind::Snapshot));
    assert_eq!(route.access_profiles, ["historian"]);
    let access = compiled
        .access()
        .entries
        .iter()
        .find(|entry| entry.route_id == "records.household.snapshot")
        .expect("snapshot has its own access inventory entry");
    assert_eq!(access.operation, Operation::Snapshot);

    let query = compiled
        .queries()
        .operations
        .iter()
        .find(|operation| operation.id == "records.household.historian.snapshot")
        .expect("snapshot query inventory is compiled");
    assert_eq!(query.kind, CompiledQueryKind::Snapshot);
    assert_eq!(query.route_id, "records.household.snapshot");
    assert_eq!(
        query.projection_fields,
        [
            "administrative-area",
            "household-code",
            "valid-from",
            "valid-to"
        ]
    );
    assert_eq!(query.filter_fields.len(), 1);
    assert_eq!(query.filter_fields[0].field, "administrative-area");
    assert!(query.sort_fields.is_empty());
    assert!(!query.processing_fields.contains(&"member-count".to_owned()));
    let temporal = query
        .temporal
        .as_ref()
        .expect("temporal entities allow snapshot validAt");
    assert_eq!(temporal.start_field, "valid-from");
    assert_eq!(temporal.end_field, "valid-to");

    let snapshot_metadata = compiled
        .metadata()
        .entities
        .iter()
        .find(|entity| entity.id == "household")
        .and_then(|entity| {
            entity
                .entries
                .iter()
                .find(|entry| entry.route_id == "records.household.snapshot")
        })
        .expect("snapshot metadata entry exists");
    assert_eq!(
        snapshot_metadata.readable_fields,
        [
            "administrative-area",
            "household-code",
            "valid-from",
            "valid-to"
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>(),
        "snapshot metadata exposes only stored fields, matching the snapshot query inventory"
    );
    assert!(
        snapshot_metadata.provenance_fields.is_empty(),
        "snapshot metadata never advertises context or provenance release"
    );
    let revision_metadata = compiled
        .metadata()
        .entities
        .iter()
        .find(|entity| entity.id == "household")
        .expect("household metadata exists")
        .entries
        .iter()
        .filter(|entry| entry.operation == Operation::Revisions)
        .collect::<Vec<_>>();
    assert_eq!(revision_metadata.len(), 2);
    for metadata in revision_metadata {
        assert_eq!(
            metadata.provenance_fields,
            [
                registry_breg::contract::ProvenanceFieldSource::Kind,
                registry_breg::contract::ProvenanceFieldSource::ReasonCode,
                registry_breg::contract::ProvenanceFieldSource::SourceReferences,
            ]
        );
    }

    let openapi = compiled
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let openapi = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
    let operation = &openapi["paths"]["/v1/records/households:snapshot"]["get"];
    assert_eq!(operation["operationId"], "records.household.snapshot");
    assert_eq!(operation["x-registry-operation"], "snapshot");
    assert_eq!(operation["x-registry-queryKind"], "snapshot");
    assert_eq!(
        query_parameter_names(&operation["parameters"]),
        [
            "$count",
            "$filter",
            "$orderby",
            "$select",
            "Accept",
            "accessProfile",
            "cursor",
            "limit",
            "snapshot",
            "traceparent",
            "validAt",
        ]
    );
    assert_eq!(
        operation["parameters"]
            .as_array()
            .expect("parameters are rendered")
            .iter()
            .find(|parameter| parameter["name"] == "validAt")
            .expect("validAt parameter exists")["schema"],
        json!({"type": "string", "format": "date"})
    );
    let response_schema = &operation["responses"]["200"]["content"]["application/json"]["schema"];
    assert!(response_schema["required"]
        .as_array()
        .expect("required properties render")
        .contains(&json!("snapshot")));
    assert_eq!(
        response_schema["properties"]["validAt"],
        json!({"type": "string", "format": "date"})
    );
    assert!(response_schema["properties"]["items"]["items"]["required"]
        .as_array()
        .expect("snapshot record required properties render")
        .contains(&json!("revisionId")));
    assert!(!serde_json::to_string(response_schema)
        .expect("schema serializes")
        .contains("reasonCode"));

    let revision_schema = &openapi["paths"]["/v1/records/households/{record_id}/revisions"]["get"]
        ["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["items"]
        ["items"];
    assert!(!revision_schema["required"]
        .as_array()
        .expect("revision item required properties render")
        .contains(&json!("changeContext")));
    let change_context = &revision_schema["properties"]["changeContext"];
    assert_eq!(change_context["additionalProperties"], false);
    let mut context_properties = change_context["properties"]
        .as_object()
        .expect("revision context properties render")
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    context_properties.sort();
    assert_eq!(
        context_properties,
        ["kind", "reasonCode", "sourceReferences"]
    );
    assert_eq!(
        change_context["properties"]["reasonCode"]["x-registry-maxBytes"],
        64
    );
    assert_eq!(change_context["properties"]["reasonCode"]["minLength"], 1);
    assert_eq!(
        change_context["properties"]["sourceReferences"]["items"]["x-registry-maxBytes"],
        256
    );
    let revision_detail_schema = &openapi["paths"]
        ["/v1/records/households/{record_id}/revisions/{revision}"]["get"]["responses"]["200"]
        ["content"]["application/json"]["schema"]["properties"]["data"];
    assert!(revision_detail_schema["properties"]
        .as_object()
        .expect("revision detail properties render")
        .contains_key("changeContext"));
    for schema in [revision_schema, revision_detail_schema] {
        assert!(
            !schema["properties"]
                .as_object()
                .expect("revision properties render")
                .contains_key("proposal"),
            "a registry without a Proposal Action declares no Proposal link"
        );
    }
}

/// The optional `proposal` member of a revision names the Proposal that wrote
/// it, so the OpenAPI document declares it only for a registry that has a
/// Proposal Action. A registry whose Actions are all immediate declares none.
#[test]
fn revision_schemas_declare_the_proposal_link_only_for_a_registry_with_proposal_actions() {
    let targets = json!([{"recordType":"target","rowBoundaries":"unrestricted"}]);
    let source = |execution: Value, operation: &str, proposals: Value| {
        json!({"datasets":{"directory": {}},
            "apiVersion":"id.registrystack.org/formats/breg/project/v1",
            "kind":"BRegProject",
            "project":{"id":"revision-proposal-link","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
            "recordTypes":{"target": {"primaryDataset":"directory","route":"targets","mutationMode":"mutable","classification":"internal",
                "fields":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"}]}},
            "actions":{"correct-name": {"execution":execution,
                "inputs":[{"id":"target","type":"reference","target":"target","required":true,"classification":"internal"},
                    {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"}],
                "plan":{"type":"fixed","effects":[{"id":"name","target":{"fromInput":"target"},"operation":"patch","set":{"name":{"fromInput":"value"}}}]}}},
            "accessProfiles":{"historian": {"default":true,"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{
                "records":[{"recordType":"target","operations":["get","revisions"],"revisionAccess":true,
                    "readableFields":["name"],"rowBoundaries":"unrestricted"}],
                "actions":[{"action":"correct-name","operations":[operation],"targets":targets}],
                "proposals":proposals}}}
        })
    };
    let proposal = source(
        json!({"mode":"proposal","proposal":{"review":{"type":"none"},
            "application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}}),
        "start",
        json!([{"action":"correct-name","operations":["get"],"party":"owner","targets":targets}]),
    );
    let immediate = source(json!({"mode":"immediate"}), "invoke", json!([]));
    let revision_schemas = |source: &Value| {
        let compiled = compile_json(&serde_json::to_vec(source).expect("source serializes"))
            .expect("the revision link project compiles");
        let openapi = compiled
            .artifacts()
            .get("generated/openapi.json")
            .expect("OpenAPI is generated");
        let openapi = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
        let list = openapi["paths"]["/v1/records/targets/{record_id}/revisions"]["get"]
            ["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["items"]
            ["items"]
            .clone();
        let detail = openapi["paths"]["/v1/records/targets/{record_id}/revisions/{revision}"]
            ["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
            ["data"]
            .clone();
        [list, detail]
    };

    for schema in revision_schemas(&proposal) {
        assert_eq!(
            schema["properties"]["proposal"],
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["actionId", "proposalId", "submissionVersion"],
                "properties": {
                    "actionId": {"type": "string"},
                    "proposalId": {"type": "string", "format": "uuid"},
                    "submissionVersion": {"type": "integer", "format": "int64", "minimum": 1}
                }
            }),
            "a registry with a Proposal Action declares the Proposal link"
        );
        assert!(!schema["required"]
            .as_array()
            .expect("revision required properties render")
            .contains(&json!("proposal")));
    }
    for schema in revision_schemas(&immediate) {
        assert!(
            schema["properties"]
                .as_object()
                .expect("revision properties render")
                .contains_key("domainData"),
            "the revision schema renders"
        );
        assert!(
            !schema["properties"]
                .as_object()
                .expect("revision properties render")
                .contains_key("proposal"),
            "a registry with only immediate Actions declares no Proposal link"
        );
    }
}

#[test]
fn snapshot_operation_rejects_unauthorized_provenance() {
    let provenance = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"snapshot-provenance","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable","classification":"internal",
            "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}]
          }},
          "accessProfiles":{"reader": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"record","operations":["snapshot"],"readableFields":["code"],
              "provenanceFields":["kind"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect_err("provenance fields require revision access");
    assert!(provenance
        .diagnostics()
        .iter()
        .any(|diagnostic| { diagnostic.code == "breg.access-profile.provenance-fields-invalid" }));
}

#[test]
fn snapshot_valid_at_openapi_schema_matches_temporal_value_type() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"snapshot-timestamp","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable","classification":"internal",
            "fields":[
              {"id":"code","type":"string","maximumLength":32,"classification":"internal"},
              {"id":"valid-from","type":"timestamp","required":true,"classification":"internal"},
              {"id":"valid-to","type":"timestamp","classification":"internal"}
            ],
            "temporal":{"startField":"valid-from","endField":"valid-to"}
          }},
          "accessProfiles":{"historian": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"record","operations":["snapshot"],"allowCount":true,
              "readableFields":["code","valid-from","valid-to"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("timestamp temporal snapshot compiles");
    assert!(compiled.queries().operations.iter().any(|operation| {
        operation.kind == CompiledQueryKind::Snapshot && operation.allow_count
    }));
    assert!(compiled
        .routes()
        .routes
        .iter()
        .all(|route| route.operation != Operation::List));
    let openapi = compiled
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let openapi = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
    let valid_at = openapi["paths"]["/v1/records/records:snapshot"]["get"]["parameters"]
        .as_array()
        .expect("parameters are rendered")
        .iter()
        .find(|parameter| parameter["name"] == "validAt")
        .expect("validAt parameter exists");
    assert_eq!(
        valid_at["schema"],
        json!({"type": "string", "format": "date-time"})
    );
    let response_schema = &openapi["paths"]["/v1/records/records:snapshot"]["get"]["responses"]
        ["200"]["content"]["application/json"]["schema"];
    assert_eq!(
        response_schema["properties"]["validAt"],
        json!({"type": "string", "format": "date-time"})
    );
}

fn query_parameter_names(parameters: &Value) -> Vec<String> {
    let mut names = parameters
        .as_array()
        .expect("parameters are an array")
        .iter()
        .map(|parameter| {
            parameter["name"]
                .as_str()
                .expect("parameter has a name")
                .to_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn query_inventory_rejects_unsupported_filter_and_sort_field_types() {
    for (member, code) in [
        (
            r#""filterableFields":["payload"]"#,
            "breg.query.filter-field-type-unsupported",
        ),
        (
            r#""sortableFields":["payload"]"#,
            "breg.query.sort-field-type-unsupported",
        ),
    ] {
        let source = format!(
            r#"{{"datasets":{{"test-dataset": {{}}}},
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"query-shape","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "recordTypes":{{"entry":{{"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
                "fields":[
                  {{"id":"payload","type":"structured","maximumBytes":256,"classification":"internal","schema":{{"type":"object","additionalProperties":false}}}}
                ]
              }}}},
              "accessProfiles":{{"operator":{{"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{{"records":[{{
                  "rowBoundaries": "unrestricted", "recordType":"entry","operations":["list"],"readableFields":["payload"],{member}
                }}]}}
              }}}}
            }}"#
        );
        let project = parse_project_json(source.as_bytes()).expect("project shape parses");
        let failure = compile_project(&project, &[], CompileProfile::Authoring)
            .expect_err("unsupported query field type is refused");
        assert!(failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code));
    }
}

#[test]
fn temporal_queries_require_profile_readable_boundary_fields() {
    let mut project = asset_project();
    let grant = project
        .access_profiles
        .first_mut()
        .expect("fixture has an access profile")
        .permissions
        .entities
        .iter_mut()
        .find(|grant| grant.entity == "asset-placement")
        .expect("fixture grants placement access");
    grant.readable_fields.remove("valid-to");

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("temporal query cannot process hidden boundary fields");
    assert!(failure.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "breg.query.temporal-field-not-readable"
            && diagnostic.path
                == "recordTypes[id=asset-placement].accessProfiles[id=asset-operator].readableFields"
            && diagnostic.message.contains("asset-operator")
            && diagnostic.message.contains("valid-to")
    }));
}

#[test]
fn temporal_start_required_diagnostic_names_the_record_and_field() {
    let mut project = asset_project();
    let field = project
        .entities
        .iter_mut()
        .find(|entity| entity.id == "asset-placement")
        .expect("fixture has temporal placements")
        .fields
        .iter_mut()
        .find(|field| field.id == "valid-from")
        .expect("fixture has a valid-time start");
    field.required = false;

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("a temporal start cannot be optional");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.field.valid-time-start-required")
        .expect("the optional start is diagnosed");
    assert_eq!(
        diagnostic.path,
        "recordTypes[id=asset-placement].fields[id=valid-from].required"
    );
}

#[test]
fn duplicate_record_api_name_diagnostic_names_the_conflicting_record() {
    let failure = compile_json(
        br#"{"datasets":{"records": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"api-names","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://api-names.example.test"},
          "recordTypes":{
            "operator": {"apiName":"Operator","primaryDataset":"records","route":"operators","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}]},
            "directory-entry": {"apiName":"Operator","primaryDataset":"records","route":"directory-entries","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}]}
          }
        }"#,
    )
    .expect_err("duplicate Record API names are refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.record-type.api-name-invalid")
        .expect("the duplicate name is diagnosed");
    assert_eq!(diagnostic.path, "recordTypes[id=operator].apiName");
}

#[test]
fn reordered_stored_field_authoring_changes_revision_but_not_query_inventory() {
    let left = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
          "project":{"id":"query-shape","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
            "fields":[
              {"id":"code","type":"string","maximumLength":32,"classification":"internal"},
              {"id":"count","type":"int64","classification":"internal"}
            ]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"entry","operations":["list"],
              "readableFields":["code","count"],"filterableFields":["count","code"],"sortableFields":["count","code"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("left source parses");
    let right = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
          "project":{"id":"query-shape","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
            "fields":[
              {"id":"count","type":"int64","classification":"internal"},
              {"id":"code","type":"string","maximumLength":32,"classification":"internal"}
            ]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"entry","operations":["list"],
              "readableFields":["count","code"],"filterableFields":["code","count"],"sortableFields":["code","count"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("right source parses");

    let left =
        compile_project(&left, &[], CompileProfile::Authoring).expect("left query source compiles");
    let right = compile_project(&right, &[], CompileProfile::Authoring)
        .expect("right query source compiles");
    assert_eq!(left.queries(), right.queries());
    assert_ne!(
        left.revision(),
        right.revision(),
        "stored field authoring order is now part of the compiled model"
    );
}

#[test]
fn duplicate_routes_fail_before_artifact_generation() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{
            "first-record": {"primaryDataset":"test-dataset","route":"hidden-route-value","mutationMode":"create-only","fields":[
              {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
            ]},
            "second-record": {"primaryDataset":"test-dataset","route":"hidden-route-value","mutationMode":"create-only","fields":[
              {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
            ]}
          },
          "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
            "records":[
              {"recordType":"first-record","operations":["get"],"readableFields":["code"], "rowBoundaries": "unrestricted"},
              {"recordType":"second-record","operations":["get"],"readableFields":["code"], "rowBoundaries": "unrestricted"}
            ]
          }}}
        }"#,
    )
    .expect("project parses");

    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("duplicate routes fail before artifact generation");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.record-type.route-duplicate")
        .expect("duplicate route has a stable diagnostic");
    assert_eq!(diagnostic.path, "recordTypes[id=second-record].route");
    let rendered = serde_json::to_string(&failure).expect("failure serializes");
    assert!(!rendered.contains("hidden-route-value"));
    for authored_value in ["hidden-route-value", "first-record", "second-record"] {
        assert!(!diagnostic.message.contains(authored_value));
    }
    for record_type in ["first-record", "second-record"] {
        assert!(failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.severity == DiagnosticSeverity::Finding
                && diagnostic.code == "breg.access.profile-unrestricted-rows"
                && diagnostic.path
                    == format!(
                        "recordTypes[id={record_type}].accessProfiles[id=reader].rowBoundaries"
                    )
        }));
    }
}

#[test]
fn production_refuses_a_digest_present_lock_without_module_source() {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
          "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "package":{"sourceRevision":"revision-1"},
          "modules":{"missing-module": {"version":"1","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},
          "recordTypes":{"object": {"primaryDataset":"test-dataset","route":"objects","mutationMode":"create-only","fields":[
            {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
          ]}},
          "accessProfiles":{"reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"object","operations":["get"],"readableFields":["code"], "rowBoundaries": "unrestricted"}]}}}
        }"#,
    )
    .expect("project parses");

    let failure = compile_project(&project, &[], CompileProfile::Production)
        .expect_err("a lock digest cannot substitute for loaded module source");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.module.source-required")
        .expect("missing source has a stable production diagnostic");
    assert_eq!(diagnostic.path, "project.modules[].id");
    let rendered = serde_json::to_string(&failure).expect("failure serializes");
    for authored_value in ["missing-module", "sha256:000000"] {
        assert!(!rendered.contains(authored_value));
    }
}

#[test]
fn verified_module_digest_changes_compiled_closure_artifact_and_revision() {
    let project_source = br#"{"datasets":{"neutral": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
      "project":{"id":"neutral","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://neutral.example.test"},
      "package":{"sourceRevision":"revision-1"},
      "manifestProjection":{"accessProfile":"reader","classificationCeiling":"internal","catalog":{"baseUrl":"https://neutral.example.test","title":"Neutral Catalog","publisher":{"id":"neutral-authority","name":"Neutral Publisher"}},"authorities":[{"id":"neutral-authority","name":"Neutral Publisher"}],"publicServices":[{"id":"neutral-service","title":"Neutral service","competentAuthority":"neutral-authority"}],"datasets":[{"id":"neutral","title":"Neutral Dataset"}],"dataServices":[{"id":"neutral-api","title":"Neutral API","endpointUrl":"https://neutral.example.test","servesDatasets":["neutral"]}]},
      "modules":{"core": {"version":"1","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}
    }"#;
    let module_source = br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{
        "alpha-record": {"primaryDataset":"neutral","route":"alpha-records","mutationMode":"create-only","fields":[
          {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
        ],"accessProfiles":{"reader": {"principalClaim":"principal","operations":["get"],"readableFields":["code"], "requiredScopes":"unrestricted","rowBoundaries":"unrestricted"}}},
        "beta-record": {"primaryDataset":"neutral","route":"beta-records","mutationMode":"create-only","fields":[
          {"id":"code","type":"string","maximumLength":8,"classification":"internal"}
        ],"accessProfiles":{"reader": {"principalClaim":"principal","operations":["get"],"readableFields":["code"], "requiredScopes":"unrestricted","rowBoundaries":"unrestricted"}}}
      }
    }"#;
    let first_module = parse_module_json(module_source).expect("module parses");
    let mut second_module = first_module.clone();
    second_module.entities[0].route = "alpha-records-v2".to_owned();
    let first_digest = module_digest(&first_module);
    let second_digest = module_digest(&second_module);
    assert_ne!(first_digest, second_digest);

    let mut first_project = parse_project_json(project_source).expect("project parses");
    first_project.modules[0].digest = Some(first_digest);
    let mut second_project = first_project.clone();
    second_project.modules[0].digest = Some(second_digest);

    let first = compile_project(&first_project, &[first_module], CompileProfile::Production)
        .expect("first verified closure compiles");
    let second = compile_project(
        &second_project,
        &[second_module],
        CompileProfile::Production,
    )
    .expect("second verified closure compiles");

    assert_ne!(first.module_closure(), second.module_closure());
    assert_ne!(
        first
            .artifacts()
            .get("compiled/modules.json")
            .expect("module closure artifact exists")
            .bytes,
        second
            .artifacts()
            .get("compiled/modules.json")
            .expect("module closure artifact exists")
            .bytes
    );
    assert_ne!(first.revision(), second.revision());
}

fn selector_project(fields: &str) -> Vec<u8> {
    format!(
        r#"{{"datasets":{{"test-dataset": {{}}}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{{"id":"selector-grammar","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
          "recordTypes":{{"record":{{"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable",
            "fields":[
              {{"id":"code","type":"string","maximumLength":32,"classification":"internal"}},
              {{"id":"area","type":"string","maximumLength":32,"classification":"internal"}},
              {{"id":"location","type":"crs84-point","precision":6,"classification":"internal"}}
            ],
            "lookups":[{{"id":"by-code","fields":{fields}}}]
          }}}},
          "accessProfiles":{{"operator":{{"default":true,"principalClaim":"sub","requiredScopes":"unrestricted","permissions":{{"records":[{{
              "rowBoundaries": "unrestricted", "recordType":"record","operations":["get"],"readableFields":["code","area"]
            }}]}}
          }}}}
        }}"#
    )
    .into_bytes()
}

#[test]
fn lookup_project_reader_uses_current_spelling() {
    let project = parse_project_yaml(&selector_project(r#"["code"]"#)).unwrap();
    let authored = serde_json::to_value(&project).unwrap();
    let record = &authored["recordTypes"]["record"];
    assert_eq!(
        record["lookups"],
        json!([{"id":"by-code","fields":["code"]}])
    );
    assert!(record.get("selectorProfiles").is_none());
}

#[test]
fn lookup_module_reader_uses_current_spelling_for_new_and_extended_record_types() {
    let project: Value = serde_json::from_slice(&selector_project(r#"["code"]"#)).unwrap();
    let record = &project["recordTypes"]["record"];
    let module = lookup_module(record);
    let parsed = parse_module_yaml(&serde_json::to_vec(&module).unwrap()).unwrap();
    let authored = serde_json::to_value(&parsed).unwrap();
    assert_eq!(
        authored["recordTypes"]["record"]["lookups"],
        record["lookups"]
    );
    assert_eq!(
        authored["extendRecordTypes"]["other"]["lookups"],
        module["extendRecordTypes"]["other"]["lookups"]
    );
}

#[test]
fn lookup_compiled_record_and_provenance_round_trip_only_current_spelling() {
    use registry_breg::model::{CompiledEntity, CompiledEntityModuleOrigins};

    let compiled = compile_json(&selector_project(r#"["code"]"#)).unwrap();
    let record = &compiled.entities()["record"];
    let mut wire = serde_json::to_value(record).unwrap();
    assert_eq!(wire["lookups"]["by-code"]["fields"], json!(["code"]));
    assert_eq!(
        serde_json::from_value::<CompiledEntity>(wire.clone()).unwrap(),
        *record
    );

    let mut origins = CompiledEntityModuleOrigins::default();
    origins
        .selector_profiles
        .insert("by-code".into(), "lookup-module".into());
    let mut provenance = serde_json::to_value(&origins).unwrap();
    assert_eq!(provenance, json!({"lookups": {"by-code": "lookup-module"}}));
    assert_eq!(
        serde_json::from_value::<CompiledEntityModuleOrigins>(provenance.clone()).unwrap(),
        origins
    );

    add_old_lookup_spelling(&mut wire, true);
    add_old_lookup_spelling(&mut provenance, true);
    assert!(serde_json::from_value::<CompiledEntity>(wire.clone()).is_err());
    assert!(serde_json::from_value::<CompiledEntityModuleOrigins>(provenance.clone()).is_err());
    wire.as_object_mut().unwrap().remove("lookups");
    provenance.as_object_mut().unwrap().remove("lookups");
    assert!(serde_json::from_value::<CompiledEntity>(wire).is_err());
    assert!(serde_json::from_value::<CompiledEntityModuleOrigins>(provenance).is_err());
}

#[test]
fn lookup_readers_refuse_old_spelling_even_with_the_current_member_present() {
    let project: Value = serde_json::from_slice(&selector_project(r#"["code"]"#)).unwrap();
    for mixed in [false, true] {
        let mut authored = project.clone();
        add_old_lookup_spelling(&mut authored["recordTypes"]["record"], mixed);
        let bytes = serde_json::to_vec(&authored).unwrap();
        let failure = parse_project_yaml(&bytes).expect_err("old project member is refused");
        assert_unknown_lookup_key(&failure, "project.recordTypes.record.selectorProfiles");

        for (collection, id) in [("recordTypes", "record"), ("extendRecordTypes", "other")] {
            let mut module = lookup_module(&project["recordTypes"]["record"]);
            add_old_lookup_spelling(&mut module[collection][id], mixed);
            let bytes = serde_json::to_vec(&module).unwrap();
            let failure = parse_module_yaml(&bytes).expect_err("old module member is refused");
            assert_unknown_lookup_key(
                &failure,
                &format!("module.{collection}.{id}.selectorProfiles"),
            );
        }
    }
}

fn lookup_module(record: &Value) -> Value {
    json!({
        "apiVersion": MODULE_API_VERSION,
        "kind": MODULE_KIND,
        "id": "lookup-module",
        "version": "1",
        "recordTypes": {"record": record},
        "extendRecordTypes": {"other": {"lookups": [{"id":"by-code","fields":["code"]}]}}
    })
}

fn add_old_lookup_spelling(record: &mut Value, mixed: bool) {
    let object = record.as_object_mut().unwrap();
    let lookup = if mixed {
        object["lookups"].clone()
    } else {
        object.remove("lookups").unwrap()
    };
    object.insert("selectorProfiles".into(), lookup);
}

fn assert_unknown_lookup_key(failure: &CompileFailure, path: &str) {
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "config.unknown-key" && diagnostic.path == path
        }),
        "{path}: {:?}",
        failure.diagnostics()
    );
}

#[test]
fn selector_profile_field_refusals_separate_unknown_names_from_cardinality() {
    let failure = compile_json(&selector_project(r#"["code","missing-field"]"#))
        .expect_err("an unknown selector field is refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|item| item.code == "breg.selector-profile.fields-unknown")
        .unwrap_or_else(|| panic!("the unknown selector field is named: {failure:?}"));
    assert_eq!(diagnostic.path, "recordTypes[id=record].lookups[].fields");
    assert!(
        diagnostic.message.contains("`missing-field`"),
        "{diagnostic:?}"
    );
    assert!(!diagnostic.message.contains("`code`"), "{diagnostic:?}");

    let failure =
        compile_json(&selector_project("[]")).expect_err("an empty selector profile is refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|item| item.code == "breg.selector-profile.fields-invalid")
        .unwrap_or_else(|| panic!("the empty selector profile is reported: {failure:?}"));
    assert!(
        diagnostic.message.contains("one to sixteen"),
        "{diagnostic:?}"
    );

    let failure = compile_json(&selector_project(r#"["code","code"]"#))
        .expect_err("a duplicated selector field is refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|item| item.code == "breg.selector-profile.fields-duplicate")
        .unwrap_or_else(|| panic!("the duplicated selector field is named: {failure:?}"));
    assert!(diagnostic.message.contains("`code`"), "{diagnostic:?}");

    let failure = compile_json(&selector_project(r#"["location"]"#))
        .expect_err("a CRS84 point selector field is refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|item| item.code == "breg.selector-profile.field-type-unsupported")
        .unwrap_or_else(|| panic!("the unsupported selector field is named: {failure:?}"));
    assert!(diagnostic.message.contains("`location`"), "{diagnostic:?}");

    compile_json(&selector_project(r#"["code","area"]"#))
        .expect("a selector profile over stored scalar fields compiles");
}

#[test]
fn entity_classification_defaults_while_field_classification_stays_explicit() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"classification-defaults","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"sub","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"record","operations":["get"],"readableFields":["code"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("an entity without an explicit classification compiles");
    let entity = &compiled.entities()["record"];
    assert_eq!(entity.classification, Classification::Internal);
    let field = &entity.stored_fields[0];
    assert_eq!(field.logical.classification, Classification::Internal);
    assert!(
        !field.required,
        "a field without `required` is optional by default"
    );

    let failure = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"classification-defaults","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable",
            "fields":[{"id":"code","type":"string","maximumLength":32}]
          }}
        }"#,
    )
    .expect_err("a field never inherits its classification from the entity");
    let diagnostic = &failure.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.missing-key");
    assert!(
        diagnostic
            .message
            .contains("the required member `classification` is missing"),
        "{diagnostic:?}"
    );
}

#[test]
fn structured_root_arrays_preserve_schema_and_closed_nested_object_validation() {
    for (schema, accepted) in [
        (
            json!({"type":"array","items":{"type":"string","enum":["a","b"]},"minItems":1,"maxItems":2,"uniqueItems":true}),
            true,
        ),
        (
            json!({"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"code":{"type":"string"}}}}),
            true,
        ),
        (
            json!({"type":"array","items":{"type":"object","properties":{"code":{"type":"string"}}}}),
            false,
        ),
        (
            json!({"type":"array","items":{"$ref":"https://example.invalid/schema"}}),
            false,
        ),
        (json!({"type":"string"}), false),
        (json!({"type":"array"}), false),
        (json!({"type":"array","items":true}), false),
    ] {
        let source = json!({"datasets":{"test-dataset": {}},
            "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
            "project":{"id":"array-schema","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://example.test"},
            "recordTypes":{"record": {"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
                "fields":[{"id":"codes","type":"structured","required":true,"classification":"internal","maximumBytes":512,"schema":schema}]}}
        });
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let result = compile_project(&project, &[], CompileProfile::Authoring);
        assert_eq!(result.is_ok(), accepted, "schema: {schema}");
        if let Ok(compiled) = result {
            assert_eq!(
                compiled.entities()["record"].fields["codes"].field_type,
                FieldTypeSource::Structured {
                    max_bytes: 512,
                    schema
                }
            );
        }
    }
}

fn headed_project(api_version: &str, kind: &str, identity_block: &str) -> Vec<u8> {
    let mut project = json!({"apiVersion": api_version, "kind": kind});
    project[identity_block] = json!({
        "id":"header-check","version":"1","defaultLanguage":"en",
        "canonicalBaseIri":"https://registry.example.test/header-check"
    });
    serde_json::to_vec(&project).expect("the project serializes")
}

fn read_refusals(bytes: &[u8]) -> Vec<(String, String, String)> {
    parse_project_yaml(bytes)
        .expect_err("the project is refused when it is read")
        .diagnostics()
        .iter()
        .map(|diagnostic| {
            (
                diagnostic.code.clone(),
                diagnostic.path.clone(),
                diagnostic.message.clone(),
            )
        })
        .collect()
}

#[test]
fn a_project_opens_with_the_breg_project_header_and_a_project_block() {
    let project = parse_project_yaml(&headed_project(
        "id.registrystack.org/formats/breg/project/v1",
        "BRegProject",
        "project",
    ))
    .expect("the stable project header is read");
    assert_eq!(project.project.id.as_str(), "header-check");
    assert_eq!(project.project.version, "1");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("a project under the stable header compiles");
}

#[test]
fn the_retired_project_api_version_is_refused_with_its_replacement_named() {
    let refused = read_refusals(&headed_project(
        "registry.registrystack.org/v1alpha1",
        "BRegProject",
        "project",
    ));
    let [(code, path, message)] = refused.as_slice() else {
        panic!("one diagnostic refuses the retired apiVersion: {refused:?}");
    };
    assert_eq!(code, "config.retired-api-version");
    assert_eq!(path, "project.apiVersion");
    assert!(
        message.contains("id.registrystack.org/formats/breg/project/v1"),
        "the refusal names the replacement: {message}"
    );
}

#[test]
fn the_retired_project_kind_is_refused_with_the_stable_kind_named() {
    let refused = read_refusals(&headed_project(
        "registry.registrystack.org/v1alpha1",
        "RegistryProject",
        "project",
    ));
    // The retired apiVersion is reported beside the kind, each at its own member.
    let [(retired, _, _), (code, path, message)] = refused.as_slice() else {
        panic!("the retired apiVersion and the retired kind are each refused: {refused:?}");
    };
    assert_eq!(retired, "config.retired-api-version");
    assert_eq!(code, "config.wrong-kind");
    assert_eq!(path, "project.kind");
    assert!(
        message.contains("BRegProject"),
        "the refusal names the stable kind: {message}"
    );
}

fn module_read_refusals(bytes: &[u8]) -> Vec<(String, String, String)> {
    parse_module_yaml(bytes)
        .expect_err("the module is refused when it is read")
        .diagnostics()
        .iter()
        .map(|diagnostic| {
            (
                diagnostic.code.clone(),
                diagnostic.path.clone(),
                diagnostic.message.clone(),
            )
        })
        .collect()
}

#[test]
fn a_module_opens_with_the_breg_module_header() {
    let module = parse_module_yaml(
        b"apiVersion: id.registrystack.org/formats/breg/module/v1\n\
          kind: BRegModule\nid: header-check\nversion: 0.1.0\n",
    )
    .expect("the module header is read");
    assert_eq!(module.id, "header-check");
    assert_eq!(module.version, "0.1.0");
}

#[test]
fn a_module_without_its_header_is_refused() {
    let refused = module_read_refusals(b"id: header-check\nversion: 0.1.0\n");
    let [(code, path, _)] = refused.as_slice() else {
        panic!("one diagnostic refuses the module without a header: {refused:?}");
    };
    assert_eq!(code, "config.missing-envelope");
    assert_eq!(path, "module");
}

#[test]
fn a_module_under_another_kind_or_api_version_is_refused_with_the_expected_one_named() {
    let refused = module_read_refusals(
        b"apiVersion: id.registrystack.org/formats/breg/module/v1\n\
          kind: BRegProject\nid: header-check\nversion: 0.1.0\n",
    );
    let [(code, path, message)] = refused.as_slice() else {
        panic!("one diagnostic refuses the other kind: {refused:?}");
    };
    assert_eq!(code, "config.wrong-kind");
    assert_eq!(path, "module.kind");
    assert!(
        message.contains("BRegModule"),
        "the refusal names the module kind: {message}"
    );

    let refused = module_read_refusals(
        b"apiVersion: id.registrystack.org/formats/breg/project/v1\n\
          kind: BRegModule\nid: header-check\nversion: 0.1.0\n",
    );
    let [(code, path, message)] = refused.as_slice() else {
        panic!("one diagnostic refuses the other apiVersion: {refused:?}");
    };
    assert_eq!(code, "config.unsupported-api-version");
    assert_eq!(path, "module.apiVersion");
    assert!(
        message.contains("id.registrystack.org/formats/breg/module/v1"),
        "the refusal names the module apiVersion: {message}"
    );
}

#[test]
fn a_module_read_as_json_opens_with_the_same_header() {
    let headed = |api_version: Option<&str>, kind: Option<&str>| {
        let mut module = json!({"id": "header-check", "version": "0.1.0"});
        if let Some(api_version) = api_version {
            module["apiVersion"] = json!(api_version);
        }
        if let Some(kind) = kind {
            module["kind"] = json!(kind);
        }
        parse_module_json(&serde_json::to_vec(&module).expect("the module encodes"))
    };
    let refusals = |failure: CompileFailure| -> Vec<(String, String)> {
        failure
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect()
    };

    let module = headed(Some(MODULE_API_VERSION), Some(MODULE_KIND)).expect("the header is read");
    assert_eq!(module.id, "header-check");

    assert_eq!(
        refusals(headed(None, None).expect_err("a module without a header is refused")),
        [("config.missing-envelope".to_owned(), "module".to_owned())]
    );
    assert_eq!(
        refusals(
            headed(
                Some("id.registrystack.org/formats/breg/project/v1"),
                Some(MODULE_KIND)
            )
            .expect_err("another apiVersion is refused")
        ),
        [(
            "config.unsupported-api-version".to_owned(),
            "module.apiVersion".to_owned()
        )]
    );
    assert_eq!(
        refusals(
            headed(Some(MODULE_API_VERSION), Some("BRegProject"))
                .expect_err("another kind is refused")
        ),
        [("config.wrong-kind".to_owned(), "module.kind".to_owned())]
    );
}

#[test]
fn the_registry_block_is_refused_with_the_project_block_named() {
    let refused = read_refusals(&headed_project(
        "id.registrystack.org/formats/breg/project/v1",
        "BRegProject",
        "registry",
    ));
    let removed = refused
        .iter()
        .find(|(code, _, _)| code == "config.removed-key")
        .unwrap_or_else(|| panic!("the registry block is refused as removed: {refused:?}"));
    assert_eq!(removed.1, "project.registry");
    assert!(
        removed.2.contains("project"),
        "the refusal names the project block: {}",
        removed.2
    );
}

/// Entity fields, derived fields, and action inputs that each declare a
/// length or size bound under the given member names. The structured field's
/// `schema` is a JSON Schema, whose own `maxLength` keyword is not a member
/// of this format.
fn bounded_fields(
    minimum_length: &str,
    maximum_length: &str,
    maximum_bytes: &str,
) -> (Value, Value, Value) {
    let mut code =
        json!({"id":"case-code","type":"string","required":true,"classification":"internal"});
    code[minimum_length] = json!(2);
    code[maximum_length] = json!(32);
    let mut note = json!({"id":"note","type":"text","classification":"internal"});
    note[maximum_length] = json!(4096);
    let mut detail = json!({
        "id":"detail","type":"structured","classification":"internal",
        "schema":{"type":"object","additionalProperties":false,
            "properties":{"label":{"type":"string","maxLength":16}}}
    });
    detail[maximum_bytes] = json!(512);
    let mut summary = json!({"id":"summary","type":"string","classification":"internal"});
    summary[maximum_length] = json!(64);
    let mut input = json!({"id":"case-code","type":"string","classification":"internal"});
    input[minimum_length] = json!(2);
    input[maximum_length] = json!(32);
    (
        json!([code, note, detail]),
        json!([{"id":"overview","sql":"sql/overview.sql","key":"id","fields":[summary]}]),
        json!([input]),
    )
}

fn bounded_field_project(
    minimum_length: &str,
    maximum_length: &str,
    maximum_bytes: &str,
) -> Vec<u8> {
    let (fields, derived, inputs) = bounded_fields(minimum_length, maximum_length, maximum_bytes);
    serde_json::to_vec(&json!({"datasets":{"test-dataset": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{"id":"field-bounds","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://registry.example.test/field-bounds"},
        "recordTypes":{"case-file": {"primaryDataset":"test-dataset","route":"case-files",
            "mutationMode":"mutable","fields":fields,"derived":derived
        }},
        "actions":{"create-case-file": {"execution":{"mode":"immediate"},"inputs":inputs,
            "plan":{"type":"fixed","effects":[{"id":"case","target":{"recordType":"case-file"},"operation":"create",
                "set":{"case-code":{"fromInput":"case-code"}}}]}
        }}
    }))
    .expect("the project serializes")
}

fn bounded_field_module(
    minimum_length: &str,
    maximum_length: &str,
    maximum_bytes: &str,
) -> Vec<u8> {
    let (fields, derived, inputs) = bounded_fields(minimum_length, maximum_length, maximum_bytes);
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1",
        "kind":"BRegModule",
        "id":"field-bounds","version":"1",
        "recordTypes":{"case-file": {"primaryDataset":"test-dataset","route":"case-files",
            "mutationMode":"mutable","fields":fields,"derived":derived
        }},
        "extendRecordTypes":{"ledger": {"fields":fields,"derived":derived}},
        "actions":{"create-case-file": {"execution":{"mode":"immediate"},"inputs":inputs,
            "plan":{"type":"fixed","effects":[{"id":"case","target":{"recordType":"case-file"},"operation":"create",
                "set":{"case-code":{"fromInput":"case-code"}}}]}
        }}
    }))
    .expect("the module serializes")
}

/// The `config.removed-key` refusals of a failed read, as path and message.
fn removed_key_refusals(failure: &CompileFailure) -> Vec<(String, String)> {
    let mut removed: Vec<(String, String)> = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "config.removed-key")
        .map(|diagnostic| (diagnostic.path.clone(), diagnostic.message.clone()))
        .collect();
    removed.sort();
    removed
}

/// The bounds one list of field declarations carries under the retired
/// names, as the refused path and the member that replaces it.
fn retired_bounds(fields: &str, bounds: &[(usize, &str)]) -> Vec<(String, &'static str)> {
    bounds
        .iter()
        .map(|(index, key)| {
            let replacement = match *key {
                "minLength" => "minimumLength",
                "maxLength" => "maximumLength",
                "maxBytes" => "maximumBytes",
                other => panic!("no retired bound is named {other}"),
            };
            (format!("{fields}[{index}].{key}"), replacement)
        })
        .collect()
}

fn assert_retired_bounds_refused(
    removed: &[(String, String)],
    mut expected: Vec<(String, &'static str)>,
) {
    expected.sort();
    assert_eq!(
        removed.iter().map(|(path, _)| path).collect::<Vec<_>>(),
        expected.iter().map(|(path, _)| path).collect::<Vec<_>>(),
        "every retired bound is refused where it is written, and no JSON Schema keyword is"
    );
    for ((path, message), (_, replacement)) in removed.iter().zip(&expected) {
        assert!(
            message.contains(&format!("`{replacement}`")),
            "the refusal at {path} names {replacement}: {message}"
        );
    }
}

const STORED_FIELD_BOUNDS: &[(usize, &str)] = &[
    (0, "minLength"),
    (0, "maxLength"),
    (1, "maxLength"),
    (2, "maxBytes"),
];

#[test]
fn field_bounds_are_written_as_minimum_length_maximum_length_and_maximum_bytes() {
    let project = parse_project_yaml(&bounded_field_project(
        "minimumLength",
        "maximumLength",
        "maximumBytes",
    ))
    .expect("a project that spells its field bounds in full is read");
    let entity = &project.entities[0];
    assert_eq!(
        entity.fields[0].field_type,
        FieldTypeSource::String {
            min_length: 2,
            max_length: 32
        }
    );
    assert_eq!(
        entity.fields[1].field_type,
        FieldTypeSource::Text { max_length: 4096 }
    );
    assert!(matches!(
        entity.fields[2].field_type,
        FieldTypeSource::Structured { max_bytes: 512, .. }
    ));
    assert_eq!(
        entity.derived[0].fields[0].field_type,
        FieldTypeSource::String {
            min_length: 0,
            max_length: 64
        }
    );
    assert_eq!(
        project.actions[0].inputs[0].field_type,
        FieldTypeSource::String {
            min_length: 2,
            max_length: 32
        }
    );

    // The project is written back with the same members it was read from.
    let written = serde_json::to_value(&project).expect("the project serializes");
    assert_eq!(
        written["recordTypes"]["case-file"]["fields"][0]["minimumLength"],
        json!(2)
    );
    assert_eq!(
        written["recordTypes"]["case-file"]["fields"][0]["maximumLength"],
        json!(32)
    );
    assert_eq!(
        written["recordTypes"]["case-file"]["fields"][2]["maximumBytes"],
        json!(512)
    );
    assert_eq!(
        written["recordTypes"]["case-file"]["fields"][2]["schema"]["properties"]["label"]
            ["maxLength"],
        json!(16),
        "a structured field's schema keeps its JSON Schema keywords"
    );
    assert_eq!(
        written["actions"]["create-case-file"]["inputs"][0]["maximumLength"],
        json!(32)
    );

    let module = parse_module_yaml(&bounded_field_module(
        "minimumLength",
        "maximumLength",
        "maximumBytes",
    ))
    .expect("a module that spells its field bounds in full is read");
    assert_eq!(
        module.extend_entities[0].fields[1].field_type,
        FieldTypeSource::Text { max_length: 4096 }
    );
}

#[test]
fn the_short_field_bound_names_are_refused_in_a_project_with_their_replacement_named() {
    let failure = parse_project_yaml(&bounded_field_project("minLength", "maxLength", "maxBytes"))
        .expect_err("a project that abbreviates its field bounds is refused");
    let mut expected = retired_bounds("project.recordTypes.case-file.fields", STORED_FIELD_BOUNDS);
    expected.extend(retired_bounds(
        "project.recordTypes.case-file.derived[0].fields",
        &[(0, "maxLength")],
    ));
    expected.extend(retired_bounds(
        "project.actions.create-case-file.inputs",
        &[(0, "minLength"), (0, "maxLength")],
    ));
    assert_retired_bounds_refused(&removed_key_refusals(&failure), expected);
}

#[test]
fn the_short_field_bound_names_are_refused_in_a_module_with_their_replacement_named() {
    let failure = parse_module_yaml(&bounded_field_module("minLength", "maxLength", "maxBytes"))
        .expect_err("a module that abbreviates its field bounds is refused");
    let mut expected = retired_bounds("module.recordTypes.case-file.fields", STORED_FIELD_BOUNDS);
    expected.extend(retired_bounds(
        "module.recordTypes.case-file.derived[0].fields",
        &[(0, "maxLength")],
    ));
    expected.extend(retired_bounds(
        "module.extendRecordTypes.ledger.fields",
        STORED_FIELD_BOUNDS,
    ));
    expected.extend(retired_bounds(
        "module.extendRecordTypes.ledger.derived[0].fields",
        &[(0, "maxLength")],
    ));
    expected.extend(retired_bounds(
        "module.actions.create-case-file.inputs",
        &[(0, "minLength"), (0, "maxLength")],
    ));
    assert_retired_bounds_refused(&removed_key_refusals(&failure), expected);
}

/// A hook handler tagged by the written union member.
fn tagged_handlers(tag: &str) -> Value {
    let mut hook_handler = json!({"destinationId":"case-intake"});
    hook_handler[tag] = json!("url");
    json!([{"id":"notify-intake","phase":"after","trigger":"created", "projection":["case-code"],"handler":hook_handler}])
}

fn tagged_handler_project(tag: &str) -> Vec<u8> {
    let hooks = tagged_handlers(tag);
    serde_json::to_vec(&json!({"datasets":{"test-dataset": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{"id":"handler-tags","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://registry.example.test/handler-tags"},
        "recordTypes":{"case-file": {"primaryDataset":"test-dataset","route":"case-files",
            "mutationMode":"mutable",
            "fields":[{"id":"case-code","type":"string","maximumLength":32,
                "classification":"internal"}],
            "hooks":hooks
        }}
    }))
    .expect("the project serializes")
}

fn tagged_handler_module(tag: &str) -> Vec<u8> {
    let hooks = tagged_handlers(tag);
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1",
        "kind":"BRegModule",
        "id":"handler-tags","version":"1",
        "recordTypes":{"case-file": {"primaryDataset":"test-dataset","route":"case-files",
            "mutationMode":"mutable",
            "fields":[{"id":"case-code","type":"string","maximumLength":32,
                "classification":"internal"}],
            "hooks":hooks
        }},
        "extendRecordTypes":{"ledger": {"hooks":hooks}}
    }))
    .expect("the module serializes")
}

fn assert_handler_kind_refused(failure: &CompileFailure, expected: &[&str]) {
    let removed = removed_key_refusals(failure);
    let mut expected = expected.to_vec();
    expected.sort();
    assert_eq!(
        removed
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        expected,
        "every handler tagged by `kind` is refused where it is written"
    );
    for (path, message) in &removed {
        assert!(
            message.contains("`type`"),
            "the refusal at {path} names `type`: {message}"
        );
    }
}

#[test]
fn a_handler_is_tagged_by_type_in_a_project_and_a_module() {
    let project = parse_project_yaml(&tagged_handler_project("type"))
        .expect("a project that tags its handlers by `type` is read");
    let written = serde_json::to_value(&project).expect("the project serializes");
    assert_eq!(
        written["recordTypes"]["case-file"]["hooks"][0]["handler"],
        json!({"type":"url","destinationId":"case-intake"})
    );

    parse_module_yaml(&tagged_handler_module("type"))
        .expect("a module that tags its handlers by `type` is read");
}

#[test]
fn a_handler_tagged_by_kind_is_refused_in_a_project_with_its_replacement_named() {
    let failure = parse_project_yaml(&tagged_handler_project("kind"))
        .expect_err("a project that tags a handler by `kind` is refused");
    assert_handler_kind_refused(
        &failure,
        &["project.recordTypes.case-file.hooks[0].handler.kind"],
    );
}

#[test]
fn a_handler_tagged_by_kind_is_refused_in_a_module_with_its_replacement_named() {
    let failure = parse_module_yaml(&tagged_handler_module("kind"))
        .expect_err("a module that tags a handler by `kind` is refused");
    assert_handler_kind_refused(
        &failure,
        &[
            "module.recordTypes.case-file.hooks[0].handler.kind",
            "module.extendRecordTypes.ledger.hooks[0].handler.kind",
        ],
    );
}

/// One consent-record entity whose validity states its longest duration
/// under `member`.
fn consent_record_entity(member: &str, value: Value) -> Value {
    let mut validity = json!({"from":"effective-at","until":"expires-at"});
    validity[member] = value;
    json!({
        "primaryDataset":"test-dataset","route":"consent-decisions",
        "mutationMode":"mutable",
        "fields":[
            {"id":"effective-at","type":"timestamp","required":true,"classification":"internal"},
            {"id":"expires-at","type":"timestamp","classification":"internal"}
        ],
        "consentRecord":{
            "subject":"subject","recipient":"recipient","purpose":"purpose","scope":"scope",
            "decision":{"field":"decision","gives":["given"],"revokes":["withdrawn"]},
            "validity":validity
        }
    })
}

fn consent_record_project(member: &str, value: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{"id":"consent-duration","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://registry.example.test/consent-duration"},
        "recordTypes":{"consent-decision": consent_record_entity(member, value)}
    }))
    .expect("the project serializes")
}

fn consent_record_module(member: &str, value: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1",
        "kind":"BRegModule",
        "id":"consent-duration","version":"1",
        "recordTypes":{"consent-decision": consent_record_entity(member, value)}
    }))
    .expect("the module serializes")
}

#[test]
fn a_consent_record_states_its_longest_duration_in_whole_days() {
    let project = parse_project_yaml(&consent_record_project("maximumDurationDays", json!(365)))
        .expect("a project that states the duration in days is read");
    let record = project.entities[0]
        .consent_record
        .as_ref()
        .expect("the consent record");
    assert_eq!(record.validity.maximum_duration_days, 365);

    // The project is written back with the member it was read from.
    let written = serde_json::to_value(&project).expect("the project serializes");
    assert_eq!(
        written["recordTypes"]["consent-decision"]["consentRecord"]["validity"],
        json!({"from":"effective-at","until":"expires-at","maximumDurationDays":365})
    );

    let module = parse_module_yaml(&consent_record_module("maximumDurationDays", json!(365)))
        .expect("a module that states the duration in days is read");
    let record = module.entities[0]
        .consent_record
        .as_ref()
        .expect("the consent record");
    assert_eq!(record.validity.maximum_duration_days, 365);
}

#[test]
fn a_consent_duration_is_an_integer_and_never_an_iso_8601_text() {
    for text in ["P365D", "365", "P1Y"] {
        parse_project_yaml(&consent_record_project("maximumDurationDays", json!(text)))
            .expect_err("a duration written as text is refused");
    }
    for number in [json!(-1), json!(1.5)] {
        parse_project_yaml(&consent_record_project("maximumDurationDays", number))
            .expect_err("a duration that is not a whole number of days is refused");
    }
}

#[test]
fn the_iso_8601_consent_duration_is_refused_in_a_project_with_its_replacement_named() {
    // The replacement text carries its own fixed example, so the value read
    // here is one that example does not use.
    let failure = parse_project_yaml(&consent_record_project("maxDuration", json!("P1Y6M")))
        .expect_err("a project that writes the duration as ISO 8601 text is refused");
    let removed = removed_key_refusals(&failure);
    assert_eq!(
        removed
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["project.recordTypes.consent-decision.consentRecord.validity.maxDuration"]
    );
    assert!(
        removed[0].1.contains("`maximumDurationDays`"),
        "the refusal names the replacement: {}",
        removed[0].1
    );
    assert!(
        !removed[0].1.contains("P1Y6M"),
        "the refusal never repeats the value it read: {}",
        removed[0].1
    );
}

#[test]
fn the_iso_8601_consent_duration_is_refused_in_a_module_with_its_replacement_named() {
    let failure = parse_module_yaml(&consent_record_module("maxDuration", json!("P365D")))
        .expect_err("a module that writes the duration as ISO 8601 text is refused");
    let removed = removed_key_refusals(&failure);
    assert_eq!(
        removed
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["module.recordTypes.consent-decision.consentRecord.validity.maxDuration"]
    );
    assert!(
        removed[0].1.contains("`maximumDurationDays`"),
        "the refusal names the replacement: {}",
        removed[0].1
    );
}

/// A project whose manifest projection describes one vocabulary and points at
/// where that vocabulary is published, under `member`.
fn external_reference_project(member: &str) -> Vec<u8> {
    let mut project: Value = serde_json::from_slice(&source_bytes::source_bytes(
        &narrowed_vocabulary_project(json!([
            {"code":"pending","label":{"en":"Pending"}},
            {"code":"active","label":{"en":"Active"}},
            {"code":"suspended","label":{"en":"Suspended"}},
            {"code":"cancelled","label":{"en":"Cancelled"}}
        ])),
    ))
    .expect("the project source is JSON");
    project["manifestProjection"]["vocabularies"][0][member] =
        json!("https://codes.example.test/authorization-status.html");
    serde_json::to_vec(&project).expect("the project is JSON")
}

#[test]
fn a_projected_vocabulary_names_where_it_is_published_as_external_reference() {
    let project = parse_project_yaml(&external_reference_project("externalReference"))
        .expect("a project that writes externalReference is read");
    let projection = project
        .manifest_projection
        .as_ref()
        .expect("the project projects a manifest");
    assert_eq!(
        projection.vocabularies[0].external_reference.as_deref(),
        Some("https://codes.example.test/authorization-status.html")
    );

    // The project is written back with the member it was read from.
    let written = serde_json::to_value(&project).expect("the project serializes");
    assert_eq!(
        written["manifestProjection"]["vocabularies"][0]["externalReference"],
        json!("https://codes.example.test/authorization-status.html")
    );

    // The Registry Manifest the projection renders keeps the member its own
    // format defines.
    let compiled =
        compile_project(&project, &[], CompileProfile::Authoring).expect("the project compiles");
    let manifest: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/manifest/registry-manifest.json")
            .expect("the projection renders a manifest")
            .bytes,
    )
    .expect("the manifest is JSON");
    assert_eq!(
        manifest["codelists"][0]["externalReference"],
        json!("https://codes.example.test/authorization-status.html")
    );
}

#[test]
fn the_abbreviated_external_reference_is_refused_with_its_replacement_named() {
    let failure = parse_project_yaml(&external_reference_project("externalRef"))
        .expect_err("a project that abbreviates the member is refused");
    let removed = removed_key_refusals(&failure);
    assert_eq!(
        removed
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["project.manifestProjection.vocabularies[0].externalRef"]
    );
    assert!(
        removed[0].1.contains("`externalReference`"),
        "the refusal names the replacement: {}",
        removed[0].1
    );
    assert!(
        !removed[0].1.contains("codes.example.test"),
        "the refusal never repeats the value it read: {}",
        removed[0].1
    );
}

/// Reads `new` as `T`, writes it back unchanged, and refuses `old` with a
/// diagnostic that lists `new` among the values the reader accepts.
fn assert_word_is_read_and_its_earlier_spelling_refused<T>(new: &str, old: &str)
where
    T: serde::de::DeserializeOwned + serde::Serialize,
{
    let name = std::any::type_name::<T>();
    let read: T = serde_json::from_value(json!(new))
        .unwrap_or_else(|error| panic!("{name} reads `{new}`: {error}"));
    assert_eq!(
        serde_json::to_value(&read).expect("the word serializes"),
        json!(new),
        "{name} writes the word it read"
    );
    let Err(error) = serde_json::from_value::<T>(json!(old)) else {
        panic!("{name} refuses `{old}`");
    };
    assert!(
        error.to_string().contains(&format!("`{new}`")),
        "{name} names `{new}` when it refuses `{old}`: {error}"
    );
}

#[test]
fn an_enumerated_word_is_read_in_kebab_case_and_refused_in_snake_case() {
    use registry_breg::contract::{
        CurrentDatePredicateSource, HookAuthenticationProfile, LookupValueOrigin,
        ManifestProjectionDatasetStatus, MutationMode, ProposalRetentionMode, ValidTimeRole,
    };
    use registry_breg::model::{
        ActionRouteKind, CompiledCurrentDateRelation, CompiledHookDeliveryMode,
        CompiledHookRetryProfile, CompiledProposalRetentionMode, CompiledQueryTemporalSemantics,
    };

    macro_rules! words {
        ($($type:ty: $($new:literal),+;)+) => {
            $($(
                assert_word_is_read_and_its_earlier_spelling_refused::<$type>(
                    $new,
                    &$new.replace('-', "_"),
                );
            )+)+
        };
    }
    words! {
        ComparisonOperator: "less-than", "less-than-or-equal", "greater-than", "greater-than-or-equal";
        CurrentDatePredicateSource: "on-or-after", "on-or-before";
        CompiledCurrentDateRelation: "on-or-after", "on-or-before";
        ProposalRetentionMode: "operator-erase";
        CompiledProposalRetentionMode: "operator-erase";
        MutationMode: "create-only";
        ValidTimeRole: "valid-from", "valid-to";
        LookupValueOrigin: "verified-claim";
        ManifestProjectionDatasetStatus: "under-development";
        HookAuthenticationProfile: "hmac-sha256-v1";
        ActionRouteKind: "target-conditions";
        CompiledQueryFilterOperator: "is-null", "is-not-null";
        CompiledQueryKind: "as-of";
        CompiledQueryTemporalSemantics: "start-inclusive-end-exclusive";
        CompiledHookDeliveryMode: "after-commit";
        CompiledHookRetryProfile: "registry-v1";
    }
}

#[test]
fn a_union_variant_is_named_in_kebab_case_and_refused_in_snake_case() {
    use registry_breg::model::CompiledPlanValue;

    fn check<T: serde::de::DeserializeOwned>(tag: &str, new: &str, rest: Value) {
        let name = std::any::type_name::<T>();
        let document = |word: &str| {
            let mut document = rest.clone();
            document[tag] = json!(word);
            document
        };
        if let Err(error) = serde_json::from_value::<T>(document(new)) {
            panic!("{name} reads `{new}`: {error}");
        }
        let old = new.replace('-', "_");
        let old_camel = {
            let mut parts = new.split('-');
            let first = parts.next().unwrap_or_default().to_owned();
            parts.fold(first, |mut word, part| {
                let mut letters = part.chars();
                if let Some(initial) = letters.next() {
                    word.extend(initial.to_uppercase());
                    word.push_str(letters.as_str());
                }
                word
            })
        };
        for earlier in [old, old_camel] {
            let Err(error) = serde_json::from_value::<T>(document(&earlier)) else {
                panic!("{name} refuses `{earlier}`");
            };
            assert!(
                error.to_string().contains(&format!("`{new}`")),
                "{name} names `{new}` when it refuses `{earlier}`: {error}"
            );
        }
    }

    check::<ConstraintSource>("type", "int-range", json!({"field": "count", "minimum": 0}));
    check::<CompiledPlanValue>("kind", "from-input", json!({"input": "a"}));
    check::<CompiledPlanValue>(
        "kind",
        "from-effect",
        json!({"effect": "a", "target_entity_id": "b"}),
    );
}

// CFG-EMPTY-1: an unset record value is stated with `isNull`, and `null` is never a comparison literal.
#[test]
fn an_unset_value_is_stated_explicitly_and_a_null_literal_is_refused() {
    use registry_breg::contract::{ActionRequirementSource, EventConditionSource};

    fn reads<T: serde::de::DeserializeOwned + serde::Serialize>(document: Value) {
        let name = std::any::type_name::<T>();
        let read = serde_json::from_value::<T>(document.clone())
            .unwrap_or_else(|error| panic!("{name} reads {document}: {error}"));
        let written = serde_json::to_value(&read).expect("a source type serializes");
        for (member, value) in document.as_object().expect("a mapping") {
            assert_eq!(&written[member], value, "{name} writes `{member}` as read");
        }
    }
    fn refuses<T: serde::de::DeserializeOwned>(document: Value) {
        let name = std::any::type_name::<T>();
        assert!(
            serde_json::from_value::<T>(document.clone()).is_err(),
            "{name} refuses {document}"
        );
    }

    reads::<ActionRequirementSource>(
        json!({"input": "subject", "when": {"field": "note", "isNull": true}}),
    );
    reads::<ActionRequirementSource>(
        json!({"input": "subject", "when": {"field": "note", "isNull": false}}),
    );
    reads::<ActionRequirementSource>(
        json!({"input": "subject", "when": {"field": "note", "equals": 3}}),
    );
    reads::<EventConditionSource>(json!({
        "before": {"field": "note", "isNull": true},
        "after": {"allOf": [
            {"field": "closed-on", "isNull": true},
            {"field": "state", "equals": true}
        ]}
    }));

    refuses::<ActionRequirementSource>(
        json!({"input": "subject", "when": {"field": "note", "equals": null}}),
    );
    refuses::<ActionRequirementSource>(
        json!({"input": "subject", "when": {"field": "note", "isNull": "yes"}}),
    );
    refuses::<EventConditionSource>(json!({"before": {"field": "note", "equals": null}}));
    refuses::<EventConditionSource>(json!({"after": {"field": "note", "equals": null}}));
    refuses::<EventConditionSource>(json!({"after": {"field": "note", "equals": {"a": 1}}}));
    refuses::<EventConditionSource>(json!({"changedAny": ["a", "a"]}));

    reads::<EventConditionSource>(json!({"changedAny": ["a", "b"]}));
    let any = serde_json::to_value(
        serde_json::from_value::<EventConditionSource>(json!({"changedAny": ["a", "b"]}))
            .expect("a fields condition is read"),
    )
    .expect("a condition serializes");
    assert_eq!(any["changedAny"], json!(["a", "b"]));

    let written = serde_json::to_value(
        serde_json::from_value::<EventConditionSource>(json!({
            "after": {"field": "state", "equals": "open"}
        }))
        .expect("a fields condition is read"),
    )
    .expect("a condition serializes");
    assert_eq!(
        written,
        json!({"after": {"field": "state", "equals": "open"}})
    );
}

#[test]
fn a_union_is_tagged_by_type_and_refused_under_its_earlier_tag() {
    fn check<T: serde::de::DeserializeOwned>(earlier: &str, word: &str, rest: Value) {
        let name = std::any::type_name::<T>();
        let document = |tag: &str| {
            let mut document = rest.clone();
            document[tag] = json!(word);
            document
        };
        if let Err(error) = serde_json::from_value::<T>(document("type")) {
            panic!("{name} reads `type: {word}`: {error}");
        }
        let Err(error) = serde_json::from_value::<T>(document(earlier)) else {
            panic!("{name} refuses `{earlier}: {word}`");
        };
        assert!(
            error.to_string().contains("`type`"),
            "{name} names `type` when it refuses `{earlier}`: {error}"
        );
    }

    check::<ConstraintSource>("kind", "unique", json!({"fields": ["code"]}));
    check::<ConstraintSource>(
        "kind",
        "compare",
        json!({"left": "a", "operator": "less-than", "right": "b"}),
    );
    check::<ConstraintSource>("kind", "int-range", json!({"field": "count", "minimum": 0}));
    check::<ConstraintSource>(
        "kind",
        "vocabulary",
        json!({"field": "state", "values": ["a"]}),
    );
    check::<ConstraintSource>(
        "kind",
        "temporal-non-overlap",
        json!({"scopeFields": ["code"], "startField": "valid_from", "endField": "valid_to"}),
    );
}

#[test]
fn an_identifier_is_read_in_the_local_grammar_and_refused_outside_it() {
    use registry_breg::action_evidence_contracts::{ActionEvidenceSource, EvidenceProviderSource};
    use registry_breg::contract::{
        AccessLogSource, ActionEffectSource, ActionHandlerWriteSource, ActionInputSource,
        ActionSource, AttachmentSlotSource, DerivedFieldSource, DerivedSource, EntitySource,
        FieldSource, HookSource, IndexSource, LookupPermissionSource,
        ManifestProjectionApplicationProfileSource, ManifestProjectionDataServiceSource,
        ManifestProjectionDatasetSource, ManifestProjectionDistributionSource,
        ManifestProjectionEntitySource, ManifestProjectionFieldSource,
        ManifestProjectionPublicServiceSource, ManifestProjectionPublisherSource,
        ManifestProjectionVocabularySource, ModuleLockSource, ProjectAccessProfileSource,
        ReadPathSource, RecipientGroupSource, RecipientOrganizationSource, SelectorProfileSource,
        VocabularySource,
    };

    const EXPECTED: &str = "a local identifier matching";

    /// Reads the document `write` builds around a well-formed identifier
    /// without refusing the identifier, and refuses it around each
    /// identifier outside the grammar without repeating what was written.
    fn check<T: serde::de::DeserializeOwned>(write: impl Fn(&str) -> Value) {
        let name = std::any::type_name::<T>();
        if let Err(error) = serde_json::from_value::<T>(write("a-b_1")) {
            assert!(
                !error.to_string().contains(EXPECTED),
                "{name} reads a local identifier: {error}"
            );
        }
        for refused in ["Upper-case", "1-leading-digit", "dotted.name", ""] {
            let Err(error) = serde_json::from_value::<T>(write(refused)) else {
                panic!("{name} refuses an identifier outside the grammar");
            };
            let error = error.to_string();
            assert!(
                error.contains(EXPECTED),
                "{name} names the grammar: {error}"
            );
            assert!(
                refused.is_empty() || !error.contains(refused),
                "{name} never repeats what it read: {error}"
            );
        }
    }

    macro_rules! identified {
        ($($type:ty),+ $(,)?) => {
            $( check::<$type>(|id| json!({"id": id})); )+
        };
    }
    identified!(
        ActionEffectSource,
        ActionEvidenceSource,
        ActionHandlerWriteSource,
        ActionInputSource,
        ActionSource,
        AttachmentSlotSource,
        DerivedFieldSource,
        DerivedSource,
        EntitySource,
        EvidenceProviderSource,
        HookSource,
        IndexSource,
        ManifestProjectionApplicationProfileSource,
        ManifestProjectionDataServiceSource,
        ManifestProjectionDatasetSource,
        ManifestProjectionDistributionSource,
        ManifestProjectionEntitySource,
        ManifestProjectionFieldSource,
        ManifestProjectionPublicServiceSource,
        ManifestProjectionPublisherSource,
        ManifestProjectionVocabularySource,
        ModuleLockSource,
        ProjectAccessProfileSource,
        ReadPathSource,
        RecipientGroupSource,
        RecipientOrganizationSource,
        RegistryModule,
        SelectorProfileSource,
        VocabularySource,
    );
    check::<FieldSource>(|id| json!({"id": id, "type": "boolean"}));
    for kind in [
        "unique",
        "compare",
        "int-range",
        "vocabulary",
        "temporal-non-overlap",
    ] {
        check::<ConstraintSource>(|id| json!({"type": kind, "id": id}));
    }

    check::<AccessLogSource>(|id| json!({"exemptions": {id: {}}}));
    check::<ActionEffectSource>(|id| json!({"set": {id: {}}}));
    check::<LookupPermissionSource>(|id| json!({"claimMapping": {id: "claim"}}));

    // The project identity is a platform shared block: only the positioned
    // project reader places its members beside the host's, so the grammar is
    // proved through that reader rather than a bare serde decode.
    let project_with_id = |id: &str| {
        serde_json::to_vec(&json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": id,
                "version": "1",
                "defaultLanguage": "en",
                "canonicalBaseIri": "https://identity-grammar.example.test"
            },
            "datasets": {"records": {}},
            "recordTypes": {"entry": {
                "primaryDataset": "records",
                "route": "entries",
                "mutationMode": "mutable",
                "fields": [{"id": "code", "type": "string", "maximumLength": 32, "classification": "internal"}]
            }}
        }))
        .expect("project document serializes")
    };
    let project = parse_project_json(&project_with_id("a-b_1"))
        .expect("the project reader reads a local identifier");
    assert_eq!(project.project.id.as_str(), "a-b_1");
    for refused in ["Upper-case", "1-leading-digit", "dotted.name", ""] {
        let failure = parse_project_json(&project_with_id(refused))
            .expect_err("the project reader refuses an identifier outside the grammar");
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == "project.project.id")
            .unwrap_or_else(|| panic!("the refusal is located at the project id: {failure:?}"));
        assert!(
            diagnostic.message.contains(EXPECTED),
            "the project reader names the grammar: {failure:?}"
        );
        assert!(
            refused.is_empty()
                || failure
                    .diagnostics()
                    .iter()
                    .all(|diagnostic| !diagnostic.message.contains(refused)),
            "the project reader never repeats what it read: {failure:?}"
        );
    }
}

#[test]
fn entity_schema_marks_the_validity_interval_and_the_non_overlap_scopes() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"temporal-schema","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{
            "assignment": {"primaryDataset":"test-dataset","route":"assignments","mutationMode":"create-only",
              "fields":[
                {"id":"district-code","apiName":"district","type":"string","maximumLength":32,"required":true,"classification":"internal"},
                {"id":"starts-on","apiName":"startsOn","type":"date","validTimeRole":"valid-from","required":true,"classification":"internal"},
                {"id":"ends-on","apiName":"endsOn","type":"date","validTimeRole":"valid-to","classification":"internal"}
              ],
              "temporal":{"startField":"starts-on","endField":"ends-on"},
              "constraints":[{
                "id":"one-per-district","type":"temporal-non-overlap",
                "scopeFields":["district-code"],"startField":"starts-on","endField":"ends-on"
              }]
            },
            "note": {"primaryDataset":"test-dataset","route":"notes","mutationMode":"create-only",
              "fields":[{"id":"text","type":"string","maximumLength":32,"classification":"internal"}]
            }
          }
        }"#,
    )
    .expect("a date-interval record type compiles");
    let schema = |id: &str| -> Value {
        let artifact = compiled
            .artifacts()
            .get(&format!("generated/schemas/{id}.schema.json"))
            .expect("entity schema is generated");
        parse_json_strict(&artifact.bytes).expect("entity schema is strict JSON")
    };

    assert_eq!(
        schema("assignment")["x-registry-temporal"],
        json!({
            "startProperty": "startsOn",
            "endProperty": "endsOn",
            "valueKind": "date",
            "semantics": "start-inclusive-end-exclusive",
            "route": "assignments",
            "nonOverlapScopeProperties": [["district"]]
        })
    );
    assert!(schema("note").get("x-registry-temporal").is_none());
}

fn proposal_recovery_project(operations: Value) -> Value {
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{"id":"proposal-recovery-finding","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://proposal-recovery-finding.example.test"},
        "datasets":{"directory": {}},
        "recordTypes":{"target": {
            "primaryDataset":"directory","route":"targets","mutationMode":"mutable",
            "mutationPolicy":{"patch":"proposal-required"},
            "fields":[
                {"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}
            ]
        }},
        "actions":{"correct-name": {
            "execution":{"mode":"proposal","proposal":{
                "review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"retain"}}},
            "inputs":[
                {"id":"target","type":"reference","target":"target","required":true,"classification":"internal"},
                {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"}
            ],
            "commitGuards":{"targets":[{"input":"target","revision":"unchanged"}]},
            "plan":{"type":"fixed","effects":[{"id":"name","target":{"fromInput":"target"},
                "operation":"patch","set":{"name":{"fromInput":"value"}}}]}
        }},
        "accessProfiles":{"clerk": {
            "default":true,"principalClaim":"sub","requiredScopes":["proposal:manage"],
            "permissions":{
                "records":[{"recordType":"target","operations":["create","get"],
                    "readableFields":["name","jurisdiction"],"writableFields":["name","jurisdiction"],
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}],
                "actions":[{"action":"correct-name","operations":["start"],"targets":[{"recordType":"target","rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}],
                "proposals":[{"action":"correct-name","operations":operations,"party":"owner",
                    "targets":[{"recordType":"target","rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}]
            }
        }}
    })
}

/// An operator closes an Action by removing its last start grant. Its open
/// Proposals go on, so the package must still compile.
#[test]
fn a_proposal_action_nobody_can_start_compiles_with_a_finding() {
    let findings = |project: &Value| {
        let project = parse_project_json(&serde_json::to_vec(project).unwrap()).unwrap();
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("an Action closed to new work compiles")
            .findings()
            .iter()
            .filter(|finding| finding.code == "breg.proposal.start-grant-missing")
            .map(|finding| (finding.path.clone(), finding.message.clone()))
            .collect::<Vec<_>>()
    };
    let mut project = proposal_recovery_project(json!(["get", "cancel"]));
    assert!(findings(&project).is_empty());
    project["accessProfiles"]["clerk"]["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("actions");
    let closed = findings(&project);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].0, "actions[id=correct-name]");
    assert!(
        closed[0]
            .1
            .contains("Rebase needs Start too, so an open Proposal a later package blocks can only be cancelled"),
        "{}",
        closed[0].1
    );
}

/// BReg compares the person who applies a Proposal with nobody, so only an
/// outside review can keep the requester from approving the own change.
#[test]
fn a_proposal_its_requester_can_apply_without_review_is_a_finding() {
    let findings = |project: &Value| {
        let project = parse_project_json(&serde_json::to_vec(project).unwrap()).unwrap();
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the project compiles")
            .findings()
            .iter()
            .filter(|finding| finding.code == "breg.proposal.initiator-not-excluded")
            .map(|finding| finding.path.clone())
            .collect::<Vec<_>>()
    };
    let path = "actions[id=correct-name].execution.proposal.review";
    let warned = proposal_recovery_project(json!(["get", "submit", "apply", "cancel"]));
    assert_eq!(findings(&warned), [path]);

    // One person may hold two profiles.
    let mut separated = proposal_recovery_project(json!(["get", "submit", "cancel"]));
    assert!(findings(&separated).is_empty(), "no profile can apply");
    let mut applier = separated["accessProfiles"]["clerk"].clone();
    applier["default"] = json!(false);
    applier["permissions"]["proposals"][0]["operations"] = json!(["get", "apply"]);
    separated["accessProfiles"]["applier"] = applier;
    assert_eq!(findings(&separated), [path]);

    let mut reviewed = warned.clone();
    reviewed["reviewAuthorities"] =
        json!({"casework":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    reviewed["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({
        "type":"required","authority":"casework","source":"targets","policy":{"id":"names"}
    });
    assert!(findings(&reviewed).is_empty(), "an outside review decides");

    // The system applies the exact submission, so no second person is claimed.
    let mut automatic = proposal_recovery_project(json!(["get", "submit", "cancel"]));
    automatic["actions"]["correct-name"]["execution"]["proposal"]["application"] =
        json!({"mode":"automatic"});
    assert!(findings(&automatic).is_empty(), "Submit applies it");
}

/// Submit compares the changed Record with the row boundary again, so an Action
/// that writes the bounded field cannot move a Record out of the caller's rows.
#[test]
fn a_submit_grant_bounded_by_the_field_its_action_changes_is_a_finding() {
    let findings = |project: &Value| {
        let project = parse_project_json(&serde_json::to_vec(project).unwrap()).unwrap();
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the project compiles")
            .findings()
            .iter()
            .filter(|finding| finding.code == "breg.proposal.submit-boundary-field-changed")
            .map(|finding| finding.path.clone())
            .collect::<Vec<_>>()
    };
    let path = "accessProfiles[id=clerk].permissions.proposals[action=correct-name].targets[recordType=target].rowBoundaries[field=jurisdiction]";
    let operations = json!(["get", "submit", "cancel"]);
    let named = proposal_recovery_project(operations.clone());
    assert!(findings(&named).is_empty(), "the change is another field");

    let mut moved = named.clone();
    moved["actions"]["correct-name"]["plan"]["effects"][0]["set"] =
        json!({"jurisdiction":{"fromInput":"value"}});
    assert_eq!(findings(&moved), [path]);

    let mut fixed = moved.clone();
    fixed["actions"]["correct-name"]["plan"]["effects"][0]["set"] =
        json!({"name":{"fromInput":"value"},"jurisdiction":{"value":"north"}});
    assert_eq!(findings(&fixed), [path], "a fixed value is not the claim");

    let mut unbounded = moved.clone();
    unbounded["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["targets"][0]
        ["rowBoundaries"] = json!([{"field":"name","claim":"name","operator":"equals"}]);
    assert!(findings(&unbounded).is_empty(), "another field bounds it");

    let mut other = moved.clone();
    other["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] =
        json!(["get", "cancel"]);
    assert!(findings(&other).is_empty(), "this grant cannot submit");

    let mut held = fixed.clone();
    let boundary = &mut held["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["targets"]
        [0]["rowBoundaries"];
    *boundary = json!([{"field":"jurisdiction","value":"north","operator":"equals"}]);
    assert!(
        findings(&held).is_empty(),
        "the Action writes the value that bounds the grant"
    );
    for set in [
        json!({"jurisdiction":{"value":"south"}}),
        json!({"jurisdiction":{"fromInput":"value"}}),
    ] {
        held["actions"]["correct-name"]["plan"]["effects"][0]["set"] = set.clone();
        assert_eq!(findings(&held), [path], "{set}");
    }
}

fn recovery_findings(operations: Value) -> Vec<String> {
    let project =
        parse_project_json(&serde_json::to_vec(&proposal_recovery_project(operations)).unwrap())
            .unwrap();
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("Proposal recovery fixture compiles")
        .findings()
        .iter()
        .filter(|finding| finding.code == "breg.proposal.recovery-grant-missing")
        .map(|finding| finding.path.clone())
        .collect()
}

#[test]
fn proposal_action_without_a_recovery_grant_is_a_finding() {
    assert_eq!(
        recovery_findings(json!(["get", "submit", "apply"])),
        ["actions[id=correct-name].execution.proposal"],
        "no profile can cancel"
    );
    assert_eq!(
        recovery_findings(json!(["submit", "cancel"])),
        ["actions[id=correct-name].execution.proposal"],
        "Cancel without a condition source in the same grant"
    );
    assert!(recovery_findings(json!(["get", "cancel"])).is_empty());
    assert!(
        recovery_findings(json!(["get", "list", "cancel"])).is_empty(),
        "Get also inspects, and List or Get supplies the Cancel condition"
    );
}
