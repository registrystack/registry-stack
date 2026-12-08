// SPDX-License-Identifier: Apache-2.0

use registry_breg::contract::parse_project_yaml;
use registry_breg::external_views::{ExternalCardinality, ExternalProjectionMode};
use registry_breg::{compile_project, CompileProfile};
use serde_json::json;

#[test]
fn access_explanation_names_external_view_and_refresh_grants() {
    let project = parse_project_yaml(include_bytes!(
        "../../../products/breg/examples/external-views/registry.yaml"
    ))
    .expect("the hand-authored example parses");
    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("the hand-authored example compiles");
    let explanation =
        serde_json::to_value(registry_breg::access::explain_access(&compiled)).unwrap();
    assert!(explanation["externalViews"]
        .as_array()
        .unwrap()
        .iter()
        .any(|grant| {
            grant["resources"]
                .as_array()
                .unwrap()
                .contains(&json!("business-holdings-indexed"))
        }));
    assert!(explanation["refreshExternalProjections"]
        .as_array()
        .unwrap()
        .contains(&json!({
            "profileId": "projection-refresh",
            "resources": ["holdings-indexed", "person-indexed"]
        })));
}

#[test]
fn maintained_licensing_example_compiles_both_modes_and_keeps_owned_fields_separate() {
    let project = parse_project_yaml(include_bytes!(
        "../../../products/breg/examples/external-views/registry.yaml"
    ))
    .expect("the hand-authored example parses");
    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("the hand-authored example compiles");
    let external = compiled.external_views();

    for (id, mode, cardinality) in [
        (
            "person-live",
            ExternalProjectionMode::Live,
            ExternalCardinality::One,
        ),
        (
            "person-indexed",
            ExternalProjectionMode::Indexed,
            ExternalCardinality::One,
        ),
        (
            "holdings-live",
            ExternalProjectionMode::Live,
            ExternalCardinality::Many,
        ),
        (
            "holdings-indexed",
            ExternalProjectionMode::Indexed,
            ExternalCardinality::Many,
        ),
    ] {
        let projection = &external.projections[id];
        assert_eq!(
            (projection.mode, projection.cardinality),
            (mode, cardinality)
        );
    }
    let holdings = &external.views["business-holdings-indexed"].links[0];
    let label = holdings.label.as_ref().expect("an explicit Person label");
    assert_eq!(label.from_field.as_str(), "person-key");
    assert_eq!(label.projection.as_str(), "person-indexed");
    assert_eq!(
        holdings
            .fields
            .iter()
            .map(|field| field.as_str())
            .collect::<Vec<_>>(),
        [
            "person-key",
            "share-class",
            "share-count",
            "shareholder-key",
            "shareholder-type"
        ],
        "the link's fields derive from the target projection"
    );
    assert!(!external.grants.contains_key("local-facts"));
    assert!(external.refresh.contains_key("projection-refresh"));
    assert!(!compiled.entities()["licence"]
        .fields
        .contains_key("family-name"));
}
