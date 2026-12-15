// SPDX-License-Identifier: Apache-2.0

//! Compile-time rules for `requiredFilters` on a record permission grant.

use registry_breg::model::{
    CompiledQueryFilterOperator, CompiledQueryKind, CompiledRequiredFilter,
};
use registry_breg::{compile_project, parse_project_json, CompileProfile, CompiledRegistry};
use serde_json::{json, Value};

#[path = "support/required_filters.rs"]
mod required_filters_support;

fn source(required_filters: Value, operations: Value) -> Value {
    json!({"datasets":{"test-dataset": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"required-filters","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://required-filters.example.test"},
        "recordTypes":{"person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable","classification":"internal",
          "fields":[{"id":"national-id","type":"string","maximumLength":32,"classification":"internal"},
                    {"id":"family-name","type":"string","maximumLength":64,"classification":"internal"},
                    {"id":"birth-date","type":"date","classification":"internal"},
                    {"id":"district","type":"string","maximumLength":32,"classification":"internal"}]}},
        "accessProfiles":{"registrar": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted",
          "permissions":{"records":[{"recordType":"person","operations":operations,
            "rowBoundaries":"unrestricted",
            "readableFields":["national-id","family-name","birth-date","district"],
            "filterableFields":["national-id","family-name","birth-date"],
            "requiredFilters":required_filters}]}}}
    })
}

fn compile(value: &Value) -> Result<CompiledRegistry, registry_breg::CompileFailure> {
    compile_project(
        &parse_project_json(&serde_json::to_vec(value).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
}

fn refusal(value: &Value) -> Vec<(String, String)> {
    compile(value)
        .expect_err("the grant is refused")
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
        .collect()
}

#[test]
fn alternatives_compile_onto_the_list_family_only() {
    let mut value = source(
        json!([{"fields":["national-id"]},{"fields":["family-name","birth-date"]}]),
        json!(["get", "list"]),
    );
    value["recordTypes"]["person"]["temporal"] = Value::Null;
    value["recordTypes"]["person"]
        .as_object_mut()
        .unwrap()
        .remove("temporal");
    let registry = compile(&value).expect("valid alternatives compile");
    // An alternative is a set, so it compiles in field order.
    let expected = json!([["national-id"], ["birth-date", "family-name"]]);
    let lists = registry
        .queries()
        .operations
        .iter()
        .filter(|operation| operation.kind == CompiledQueryKind::List)
        .collect::<Vec<_>>();
    assert_eq!(lists.len(), 1);
    assert_eq!(
        serde_json::to_value(&lists[0].required_filters).unwrap(),
        expected
    );
    assert_eq!(
        serde_json::from_value::<Vec<CompiledRequiredFilter>>(expected).unwrap(),
        lists[0].required_filters,
    );
}

#[test]
fn a_grant_without_required_filters_compiles_to_none() {
    let mut value = source(json!([]), json!(["get", "list"]));
    value["accessProfiles"]["registrar"]["permissions"]["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("requiredFilters");
    let registry = compile(&value).expect("grant compiles");
    assert!(registry
        .queries()
        .operations
        .iter()
        .all(|operation| operation.required_filters.is_empty()));
}

#[test]
fn a_required_filter_can_bound_every_named_term_by_length() {
    let registry = compile(&source(
        json!([{"fields":["national-id","family-name"],"minimumLength":3}]),
        json!(["get", "list"]),
    ))
    .expect("a length bound on required string terms compiles");
    let list = registry
        .queries()
        .operations
        .iter()
        .find(|operation| operation.kind == CompiledQueryKind::List)
        .unwrap();
    assert_eq!(
        list.required_filters[0].fields(),
        ["family-name", "national-id"]
    );
    assert_eq!(list.required_filters[0].minimum_length(), Some(3));
    let compiled = serde_json::to_value(&list.required_filters).unwrap();
    assert_eq!(
        compiled,
        json!([{"fields":["family-name","national-id"],"minimumLength":3}])
    );
    assert_eq!(
        serde_json::from_value::<Vec<CompiledRequiredFilter>>(compiled).unwrap(),
        list.required_filters,
    );
    let explanation =
        serde_json::to_value(registry_breg::access::explain_access(&registry)).unwrap();
    assert_eq!(
        explanation["recordTypes"][0]["profiles"][0]["requiredFilters"],
        json!([{"fields":["family-name","national-id"],"minimumLength":3}])
    );
}

#[test]
fn a_required_term_length_must_be_possible_for_each_field() {
    let base =
        "recordTypes[id=person].accessProfiles[id=registrar].requiredFilters[0].minimumLength";
    for (fields, length) in [
        (json!(["national-id", "family-name"]), 33),
        (json!(["birth-date"]), 3),
    ] {
        let found = refusal(&source(
            json!([{"fields":fields,"minimumLength":length}]),
            json!(["list"]),
        ));
        assert!(
            found.contains(&(
                "breg.access-profile.required-filters-minimum-length-invalid".to_owned(),
                base.to_owned(),
            )),
            "{found:?}"
        );
    }
}

#[test]
fn a_zero_minimum_length_is_refused_at_the_authored_member() {
    let value = source(
        json!([{"fields":["national-id"],"minimumLength":0}]),
        json!(["list"]),
    );
    let failure = parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap_err();
    assert!(failure.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "config.out-of-range"
            && diagnostic
                .path
                .ends_with("requiredFilters[0].minimumLength")
    }));
}

#[test]
fn lookups_and_gets_are_not_governed() {
    let mut value = source(
        json!([{"fields":["national-id"]}]),
        json!(["get", "list", "lookup"]),
    );
    value["recordTypes"]["person"]["lookups"] =
        json!([{"id":"by-national-id","fields":["national-id"]}]);
    value["accessProfiles"]["registrar"]["permissions"]["records"][0]["lookups"] =
        json!([{"selector":"by-national-id","valueOrigin":"request"}]);
    let registry = compile(&value).expect("lookup grant compiles");
    for operation in &registry.queries().operations {
        if operation.selector_fields.is_empty() {
            assert_eq!(operation.required_filters.len(), 1, "{}", operation.id);
        } else {
            assert!(operation.required_filters.is_empty(), "{}", operation.id);
        }
    }
}

/// A bulk export lists its pages with no `$filter`, so under `requiredFilters`
/// its first page would always answer `query.filter-required`.
#[test]
fn a_grant_with_required_filters_cannot_export() {
    let mut value = source(json!([{"fields":["national-id"]}]), json!(["get", "list"]));
    value["accessProfiles"]["registrar"]["permissions"]["records"][0]["allowDataExport"] =
        json!(true);
    let found = refusal(&value);
    assert!(
        found.contains(&(
            "breg.access-profile.required-filters-export-unsupported".to_owned(),
            "recordTypes[id=person].accessProfiles[id=registrar].allowDataExport".to_owned()
        )),
        "{found:?}"
    );
    value["accessProfiles"]["registrar"]["permissions"]["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("requiredFilters");
    assert!(compile(&value).is_ok());
}

#[test]
fn invalid_required_filters_are_refused_with_a_code_and_path() {
    let base = "recordTypes[id=person].accessProfiles[id=registrar].requiredFilters";
    let cases = [
        (
            json!([{"fields":["national-id"]}]),
            json!(["get"]),
            "breg.access-profile.required-filters-list-required",
            base.to_owned(),
        ),
        (
            json!([{"fields":["district"]}]),
            json!(["list"]),
            "breg.access-profile.required-filters-field-not-filterable",
            format!("{base}[0].fields[field=district]"),
        ),
        (
            json!([{"fields":[]}]),
            json!(["list"]),
            "breg.access-profile.required-filters-empty",
            format!("{base}[0].fields"),
        ),
        (
            json!([{"fields":["national-id","family-name"]},{"fields":["family-name","national-id"]}]),
            json!(["list"]),
            "breg.access-profile.required-filters-duplicate",
            format!("{base}[1]"),
        ),
        (
            json!((0..9)
                .map(|_| json!({"fields":["national-id"]}))
                .collect::<Vec<_>>()),
            json!(["list"]),
            "breg.access-profile.required-filters-too-many",
            base.to_owned(),
        ),
    ];
    for (required, operations, code, path) in cases {
        let found = refusal(&source(required, operations));
        assert!(
            found.contains(&(code.to_owned(), path.clone())),
            "expected {code} at {path}, got {found:?}"
        );
    }
}

#[test]
fn an_alternative_no_filter_can_carry_is_refused() {
    // A `$filter` holds at most 32 predicates, so an alternative of 33 fields
    // could never be met.
    let fields = (0..33)
        .map(|index| format!("code-{index}"))
        .collect::<Vec<_>>();
    let mut value = source(json!([{"fields": fields}]), json!(["list"]));
    let person = &mut value["recordTypes"]["person"];
    for field in &fields {
        person["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": field,
            "type": "string", "maximumLength": 32, "classification": "internal"}));
    }
    let grant = &mut value["accessProfiles"]["registrar"]["permissions"]["records"][0];
    grant["readableFields"] = json!(fields);
    grant["filterableFields"] = json!(fields);
    let found = refusal(&value);
    let expected = (
        "breg.access-profile.required-filters-too-many".to_owned(),
        "recordTypes[id=person].accessProfiles[id=registrar].requiredFilters[0].fields".to_owned(),
    );
    assert!(
        found.contains(&expected),
        "expected {expected:?}, got {found:?}"
    );
}

fn with_details_and_validity(mut value: Value, temporal: bool) -> Value {
    if temporal {
        value["project"]["timezone"] = json!("UTC");
    }
    let person = &mut value["recordTypes"]["person"];
    let fields = person["fields"].as_array_mut().unwrap();
    fields.push(
        json!({"id":"details","type":"structured","maximumBytes":1024,
        "schema":{"type":"object","additionalProperties":false},"classification":"internal"}),
    );
    let mut readable = vec![
        "national-id",
        "family-name",
        "birth-date",
        "district",
        "details",
    ];
    if temporal {
        fields.push(
            json!({"id":"valid-from","type":"date","required":true,"classification":"internal"}),
        );
        fields.push(json!({"id":"valid-to","type":"date","classification":"internal"}));
        person["temporal"] = json!({"startField":"valid-from","endField":"valid-to"});
        readable.extend(["valid-from", "valid-to"]);
    }
    value["accessProfiles"]["registrar"]["permissions"]["records"][0]["readableFields"] =
        json!(readable);
    value
}

#[test]
fn a_field_no_eq_filter_can_match_is_refused() {
    let expected = (
        "breg.access-profile.required-filters-field-not-equality-filterable".to_owned(),
        "recordTypes[id=person].accessProfiles[id=registrar].requiredFilters[field=details]"
            .to_owned(),
    );
    for temporal in [false, true] {
        let mut value = with_details_and_validity(
            source(json!([{"fields":["details"]}]), json!(["list"])),
            temporal,
        );
        value["accessProfiles"]["registrar"]["permissions"]["records"][0]["filterableFields"] =
            json!(["national-id", "details"]);
        let found = refusal(&value);
        assert!(
            found.contains(&expected),
            "temporal={temporal}: expected {expected:?}, got {found:?}"
        );
    }
}

#[test]
fn current_and_as_of_lists_carry_the_list_requirement_and_its_eq_fields() {
    // The list check of each required field stands for `current` and `as-of`
    // because they compile from the same grant with the same filterable
    // fields, so a requirement `list` can meet, they can meet too.
    let value = with_details_and_validity(
        source(json!([{"fields":["national-id"]}]), json!(["list"])),
        true,
    );
    let registry = compile(&value).expect("temporal grant compiles");
    let eq_fields = |kind: CompiledQueryKind| {
        let operation = registry
            .queries()
            .operations
            .iter()
            .find(|operation| operation.kind == kind && operation.selector_fields.is_empty())
            .unwrap_or_else(|| panic!("{kind:?} compiles"));
        let fields = operation
            .filter_fields
            .iter()
            .filter(|field| {
                field
                    .operators
                    .contains(&CompiledQueryFilterOperator::Equals)
            })
            .map(|field| field.field.clone())
            .collect::<Vec<_>>();
        (operation.required_filters.clone(), fields)
    };
    let list = eq_fields(CompiledQueryKind::List);
    assert_eq!(
        list.0,
        [CompiledRequiredFilter::Fields(vec![
            "national-id".to_owned()
        ])]
    );
    for kind in [CompiledQueryKind::Current, CompiledQueryKind::AsOf] {
        assert_eq!(eq_fields(kind), list, "{kind:?}");
    }
}

#[test]
fn an_empty_list_of_alternatives_is_refused_by_the_reader() {
    // An empty list reads as both "no criteria" and "no list passes", so an
    // author omits the member to put no criteria on lists.
    let value = source(json!([]), json!(["list"]));
    let failure = parse_project_json(&serde_json::to_vec(&value).unwrap())
        .expect_err("an empty requiredFilters is refused rather than read as absent");
    let found = failure
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        vec![(
            "config.invalid-value",
            "project.accessProfiles.registrar.permissions.records[0].requiredFilters"
        )],
        "{failure:?}"
    );
    assert!(
        failure.diagnostics()[0]
            .message
            .contains("Omit requiredFilters"),
        "{failure:?}"
    );
}

#[test]
fn a_repeated_field_inside_an_alternative_is_refused_by_the_reader() {
    let value = source(
        json!([{"fields":["national-id","national-id"]}]),
        json!(["list"]),
    );
    let failure = parse_project_json(&serde_json::to_vec(&value).unwrap())
        .expect_err("a repeated field is refused rather than collapsed");
    let found = failure
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        vec![(
            "config.duplicate-item",
            "project.accessProfiles.registrar.permissions.records[0].requiredFilters[0].fields[1]"
        )],
        "{failure:?}"
    );
}

#[test]
fn an_unknown_member_inside_an_alternative_is_refused() {
    let value = source(
        json!([{"fields":["national-id"],"operator":"eq"}]),
        json!(["list"]),
    );
    let failure = parse_project_json(&serde_json::to_vec(&value).unwrap())
        .expect_err("unknown members are refused");
    assert_eq!(failure.diagnostics()[0].code, "config.unknown-key");
}

fn list_query_profiles(registry: &CompiledRegistry) -> Value {
    let openapi = registry
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let document: Value = serde_json::from_slice(&openapi.bytes).expect("OpenAPI is JSON");
    document["paths"]["/v1/records/people"]["get"]["x-registry-queryProfiles"]["registrar"].clone()
}

#[test]
fn the_query_profile_publishes_required_filters_as_api_property_alternatives() {
    let mut value = source(
        json!([
            {"fields":["national-id"], "minimumLength": 4},
            {"fields":["family-name","birth-date"]}
        ]),
        json!(["get", "list"]),
    );
    value["recordTypes"]["person"]
        .as_object_mut()
        .unwrap()
        .remove("temporal");
    let profile = list_query_profiles(&compile(&value).expect("valid alternatives compile"));
    assert_eq!(
        profile["requiredFilters"],
        json!([
            {"fields": ["nationalId"], "minimumLength": 4},
            {"fields": ["birthDate", "familyName"]}
        ])
    );
}

#[test]
fn the_query_profile_publishes_an_empty_list_without_required_filters() {
    let mut value = source(json!([]), json!(["get", "list"]));
    value["accessProfiles"]["registrar"]["permissions"]["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("requiredFilters");
    let profile = list_query_profiles(&compile(&value).expect("grant compiles"));
    assert_eq!(profile["requiredFilters"], json!([]));
}

#[test]
fn required_filters_leave_64_bytes_in_the_client_problem_budget() {
    use required_filters_support::MAXIMUM_FILTER_REQUIRED_BYTES;

    assert!(
        required_filters_support::build_exact_problem_size_fixture(100).is_err(),
        "targets smaller than the base fixture must fail cleanly instead of looping"
    );
    assert!(
        required_filters_support::build_exact_problem_size_fixture(16 * 1024).is_err(),
        "targets above the bounded fixture capacity must fail cleanly"
    );

    let largest_admitted =
        required_filters_support::build_exact_problem_size_fixture(MAXIMUM_FILTER_REQUIRED_BYTES)
            .expect("largest admitted fixture builds");
    assert_eq!(
        required_filters_support::expected_problem_len(&largest_admitted.required_filters),
        8128
    );
    let compiled_largest = compile(&largest_admitted.project)
        .expect("8128-byte query.filter-required problem compiles");
    assert_eq!(
        list_query_profiles(&compiled_largest)["requiredFilters"],
        largest_admitted.required_filters
    );

    let first_excessive = required_filters_support::build_exact_problem_size_fixture(
        MAXIMUM_FILTER_REQUIRED_BYTES + 1,
    )
    .expect("first excessive fixture builds");
    assert_eq!(
        required_filters_support::expected_problem_len(&first_excessive.required_filters),
        8129
    );
    let failure = compile(&first_excessive.project).expect_err("first excessive grant is refused");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.code == "breg.access-profile.required-filters-too-large"
                && diagnostic.path
                    == "recordTypes[id=person].accessProfiles[id=registrar].requiredFilters"
        })
        .unwrap_or_else(|| panic!("expected required-filters-too-large, got {failure:?}"));
    assert_eq!(
        diagnostic.message,
        "requiredFilters produces a query.filter-required problem response of 8129 bytes, exceeding the 8128-byte limit"
    );
}
