// SPDX-License-Identifier: Apache-2.0
use super::{flatten, flatten_shape, project, projection_shape, recipient_shape, shape, KeyPath};
use crate::{fields, Basis, Bounds, Field, Fields, Index, Type};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_yaml::BoundedU32;
use serde_json::{json, Value};

fn source() -> Field {
    serde_json::from_value(json!({
        "type":"collection", "basis":"confirmed", "maximumItems":3, "maximumBytes":1024,
        "identity":"id", "items":{
            "id":{"type":"reference", "basis":"confirmed"},
            "privateNote":{"type":"string", "maximumLength":40, "basis":"confirmed"},
            "exits":{
                "type":"collection", "basis":"confirmed", "maximumItems":2, "maximumBytes":256,
                "identity":"gate", "items":{
                    "gate":{"type":"reference", "basis":"confirmed"},
                    "open":{"type":"boolean", "basis":"confirmed"}
                }
            }
        }
    }))
    .unwrap()
}

fn rows() -> Value {
    json!([
        {"id":"A", "privateNote":"private-a", "exits":[
            {"gate":"1","open":true}, {"gate":"2","open":false}
        ]},
        {"id":"B", "privateNote":"private-b", "exits":[{"gate":"1","open":false}]},
        {"id":"C", "privateNote":"private-c", "exits":[]}
    ])
}

fn exits(f: &mut Field) -> &mut Field {
    f.items.as_mut().unwrap().get_mut("exits").unwrap()
}

#[test]
fn a_small_sample_cannot_make_an_excessive_nested_shape_safe() {
    let mut excessive = source();
    excessive.maximum_items = Some(BoundedU32::new(5000).unwrap());
    assert!(!excessive.accepts(&rows()));
}

#[test]
fn nested_errors_reach_the_declared_leaf_without_disclosing_a_value() {
    let mut malformed = rows();
    malformed[1]["exits"][0]["open"] = json!("sensitive-canary");
    let fields = Fields::from([("sites".to_owned(), source())]);
    let failure = fields::validate(&fields, &json!({"sites":malformed}), "lookup").unwrap_err();
    assert_eq!(failure.field, "lookup.sites.exits.open");
    assert!(!serde_json::to_string(&failure)
        .unwrap()
        .contains("sensitive-canary"));
}

const AT: &str = "lookup.sites";

fn recipient() -> Field {
    let mut field = source();
    field.identity = None;
    field.items.as_mut().unwrap().retain(|k, _| k == "exits");
    let child = exits(&mut field);
    child.identity = None;
    child.items.as_mut().unwrap().remove("gate");
    field
}

fn columns() -> Index<String> {
    Index::from([
        ("site".into(), "parent.id".into()),
        ("exit".into(), "child.gate".into()),
        ("open".into(), "child.open".into()),
    ])
}

fn path(site: &str, gate: &str) -> KeyPath {
    vec![
        (String::new(), site.to_owned()),
        ("exits".to_owned(), gate.to_owned()),
    ]
}

#[test]
fn aggregate_costs_include_each_copy_of_each_child() {
    let mut f = source();
    let bounds = shape(&f, AT).unwrap();
    assert_eq!(
        (bounds.depth, bounds.items, bounds.bytes),
        (2, 9, 1024 + 3 * 256)
    );
    let members = f.items.as_mut().unwrap();
    members.insert("entries".to_owned(), members["exits"].clone());
    let bounds = shape(&f, AT).unwrap();
    assert_eq!((bounds.items, bounds.bytes), (15, 1024 + 6 * 256));
    f.maximum_items = Some(BoundedU32::new(2001).unwrap());
    assert!(shape(&f, AT).is_err());
    f.maximum_items = Some(BoundedU32::new(64).unwrap());
    exits(&mut f).maximum_bytes = Some(BoundedU32::new(1_048_576).unwrap());
    let error = shape(&f, AT).unwrap_err();
    assert!(error.message.contains(&Bounds::LIMITS.bytes.to_string()));
}

#[test]
fn depth_limit_is_inclusive_even_for_one_row_per_parent() {
    let mut f = source();
    f.maximum_items = Some(BoundedU32::new(1).unwrap());
    f.items.as_mut().unwrap().remove("exits");
    for depth in 1..=Bounds::LIMITS.depth {
        assert_eq!(shape(&f, AT).unwrap().depth, depth);
        let mut parent = source();
        parent.maximum_items = f.maximum_items;
        *exits(&mut parent) = f;
        f = parent;
    }
    assert!(shape(&f, AT)
        .unwrap_err()
        .message
        .contains(&Bounds::LIMITS.depth.to_string()));
}

#[test]
fn owner_keys_must_be_confirmed_and_present_at_every_level() {
    let mut field = source();
    field.identity = None;
    assert!(shape(&field, AT).is_err());
    for property in ["optional", "basis", "type", "name"] {
        let mut f = source();
        let child = exits(&mut f);
        let gate = child.items.as_mut().unwrap().get_mut("gate").unwrap();
        match property {
            "optional" => gate.optional = true,
            "basis" => gate.basis = Basis::Derived,
            "type" => gate.kind = Type::Boolean,
            _ => child.identity = None,
        }
        assert!(shape(&f, AT).is_err());
    }
    let subset = recipient();
    assert!(recipient_shape(&subset, AT).is_ok());
    assert!(shape(&subset, AT).is_err());
}

#[test]
fn projection_keeps_empty_parents_and_private_ancestry_after_removing_keys() {
    let output = project(&source(), Some(&rows()), &recipient(), AT)
        .unwrap()
        .unwrap();
    assert_eq!(
        output.value,
        json!([
            {"exits":[{"open":true},{"open":false}]},
            {"exits":[{"open":false}]},
            {"exits":[]}
        ])
    );
    assert_eq!(
        output.paths,
        ["A", "B", "C"].map(|k| vec![(String::new(), k.to_owned())])
    );
    assert_eq!(
        output.descendants["exits"],
        [path("A", "1"), path("A", "2"), path("B", "1")]
    );
    let counts = output
        .value
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let exits = row["exits"].as_array().unwrap();
            (
                exits.len(),
                exits.iter().filter(|v| v["open"] == true).count(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(counts, [(2, 1), (1, 0), (0, 0)]);
}

#[test]
fn flatten_keeps_full_keys_when_distinct_parents_reuse_a_child_key() {
    let output = flatten(&source(), &rows(), "exits", &columns(), 6, 20000, AT).unwrap();
    assert_eq!(
        output.value,
        json!([
            {"site":"A","exit":"1","open":true},
            {"site":"A","exit":"2","open":false},
            {"site":"B","exit":"1","open":false}
        ])
    );
    let expected = [path("A", "1"), path("A", "2"), path("B", "1")];
    output.verify_paths(&expected, &Index::new(), AT).unwrap();
    let mut moved = expected.clone();
    moved[0] = path("B", "1");
    assert!(output.verify_paths(&moved, &Index::new(), AT).is_err());
    assert!(output
        .verify_paths(&expected[..2], &Index::new(), AT)
        .is_err());
    let private = Index::from([("open".into(), "child.open".into())]);
    let flat = flatten(&source(), &rows(), "exits", &private, 6, 2048, AT).unwrap();
    assert_eq!(
        flat.value,
        json!([{"open":true},{"open":false},{"open":false}])
    );
    assert_eq!(flat.paths, expected);
    let open = flat
        .value
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["open"] == true)
        .count();
    assert_eq!(open, 1);
}

#[test]
fn absent_optional_lists_stay_absent_and_never_look_like_empty_pages() {
    let mut f = source();
    let mut requested = recipient();
    assert!(project(&f, None, &requested, AT).is_err());
    f.optional = true;
    requested.optional = true;
    assert!(project(&f, None, &requested, AT).unwrap().is_none());
    assert_eq!(
        project(&f, Some(&json!([])), &requested, AT)
            .unwrap()
            .unwrap()
            .value,
        json!([])
    );
    exits(&mut f).optional = true;
    exits(&mut requested).optional = true;
    let mut incomplete = rows();
    incomplete[1].as_object_mut().unwrap().remove("exits");
    let selected = project(&f, Some(&incomplete), &requested, AT)
        .unwrap()
        .unwrap();
    assert_eq!(selected.value[1], json!({}));
    assert_eq!(selected.value[2], json!({"exits":[]}));
    assert!(flatten(&f, &incomplete, "exits", &columns(), 6, 20000, AT).is_err());
}

#[test]
fn same_name_projection_never_upgrades_a_basis_or_changes_a_resource() {
    let mut f = source();
    let mut to = recipient();
    exits(&mut f)
        .items
        .as_mut()
        .unwrap()
        .get_mut("open")
        .unwrap()
        .basis = Basis::Derived;
    assert!(projection_shape(&f, &to, AT).is_err());
    exits(&mut to)
        .items
        .as_mut()
        .unwrap()
        .get_mut("open")
        .unwrap()
        .basis = Basis::Derived;
    projection_shape(&f, &to, AT).unwrap();
    let mut resource = source();
    resource
        .items
        .as_mut()
        .unwrap()
        .get_mut("id")
        .unwrap()
        .resource = Some(crate::Resource {
        source: "owner.records".into(),
        kind: "site".into(),
        name: "places".into(),
    });
    assert!(projection_shape(&resource, &source(), AT).is_err());
    f.basis = Basis::Proposed;
    assert!(projection_shape(&f, &to, AT).is_err());
    let flat = flatten_shape(&f, "exits", &columns(), 6, 20000, AT).unwrap();
    assert_eq!(flat.basis, Basis::Proposed);
    assert!(flat
        .items
        .unwrap()
        .values()
        .all(|member| member.basis == Basis::Proposed));
}

#[test]
fn projection_rejects_an_undeclared_name_or_incompatible_leaf_even_without_rows() {
    for case in ["missing", "wrongType", "required", "maximum", "unsupported"] {
        let mut from = source();
        let mut to = recipient();
        let member = exits(&mut to).items.as_mut().unwrap();
        let open = member.get_mut("open").unwrap();
        match case {
            "missing" => {
                member.insert(
                    "invented".to_owned(),
                    Field {
                        kind: Type::Boolean,
                        ..Field::default()
                    },
                );
            }
            "wrongType" => open.kind = Type::Date,
            "required" => {
                exits(&mut from)
                    .items
                    .as_mut()
                    .unwrap()
                    .get_mut("open")
                    .unwrap()
                    .optional = true
            }
            "maximum" => exits(&mut to).maximum_items = Some(BoundedU32::new(1).unwrap()),
            _ => open.kind = Type::String,
        }
        assert!(project(&from, Some(&json!([])), &to, AT).is_err(), "{case}");
    }
}

#[test]
fn full_input_is_checked_before_dropping_an_unrequested_field_or_filtering() {
    let mut bad = vec![];
    for change in 0..8 {
        let mut v = rows();
        match change {
            0 => v[2]["id"] = json!("B"),
            1 => v[0]["exits"][1]["gate"] = json!("1"),
            2 => v[1]["exits"][0]["unapproved-canary"] = json!(true),
            3 => {
                v[2].as_object_mut().unwrap().remove("privateNote");
            }
            4 => {
                v[1]["exits"][0].as_object_mut().unwrap().remove("open");
            }
            5 => v[1]["privateNote"] = json!(false),
            6 => {
                v[0]["exits"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"gate":"3","open":true}));
            }
            _ => v[2] = Value::Null,
        }
        bad.push(v);
    }
    for value in [
        json!(null),
        json!({}),
        json!([]),
        json!(0),
        json!("sensitive-canary"),
    ] {
        for key in ["open", "gate"] {
            let mut v = rows();
            v[1]["exits"][0][key] = value.clone();
            if key != "gate" || !value.is_string() {
                bad.push(v);
            }
        }
    }
    for value in bad {
        assert!(!source().accepts(&value));
        let Err(diagnostic) = project(&source(), Some(&value), &recipient(), AT) else {
            panic!("invalid owner row accepted")
        };
        assert!(!serde_json::to_string(&diagnostic)
            .unwrap()
            .contains("canary"));
        assert!(flatten(&source(), &value, "exits", &columns(), 6, 20000, AT).is_err());
    }
}

#[test]
fn canonical_limits_include_array_framing_escapes_and_utf8_at_each_level() {
    let mut v = rows();
    v[0]["exits"][0]["gate"] = json!("Ω\"");
    let mut f = source();
    let bound =
        |v: &Value| Some(BoundedU32::new(canonicalize_json(v).unwrap().len() as u32).unwrap());
    f.maximum_bytes = bound(&v);
    exits(&mut f).maximum_bytes = bound(&v[0]["exits"]);
    assert!(f.accepts(&v));
    let mut oversized = v.clone();
    oversized[0]["privateNote"] = json!("private-a+");
    assert!(!f.accepts(&oversized));
    f.maximum_bytes = Some(BoundedU32::new(1024).unwrap());
    v[0]["exits"][0]["gate"] = json!("Ω\"+");
    assert!(!f.accepts(&v));
    let Err(failure) = project(&f, Some(&v), &recipient(), AT) else {
        panic!("oversized child")
    };
    assert_eq!(failure.field, "lookup.sites.exits");
    assert!(failure
        .message
        .contains(&exits(&mut f).maximum_bytes.unwrap().get().to_string()));
}

#[test]
fn flatten_rejects_joins_implicit_descent_and_excess_before_returning_anything() {
    for bad in [
        "elsewhere.id",
        "parent.exits",
        "child.open.part",
        "child.missing",
        "id",
        "child.0",
    ] {
        let columns = Index::from([("destination".into(), bad.into())]);
        assert!(flatten_shape(&source(), "exits", &columns, 6, 20000, AT).is_err());
    }
    for (items, bytes) in [
        (0, 20000),
        (5, 20000),
        (6, 0),
        (6, 1),
        (6, 1_048_577),
        (10001, 20000),
    ] {
        assert!(flatten_shape(&source(), "exits", &columns(), items, bytes, AT).is_err());
    }
    assert!(flatten(&source(), &rows(), "exits", &columns(), 6, 10, AT).is_err());
    assert!(flatten_shape(&source(), "id", &columns(), 6, 20000, AT).is_err());
}

#[test]
fn malformed_leaf_reports_the_type_and_its_declared_path() {
    let mut field = source();
    exits(&mut field)
        .items
        .as_mut()
        .unwrap()
        .get_mut("open")
        .unwrap()
        .kind = Type::String;
    let error = shape(&field, AT).unwrap_err();
    assert_eq!(error.path, "/lookup/sites/exits/open");
    assert!(error.message.contains("String"));
    assert!(!error.suggested_action.is_empty());
}

#[test]
fn projected_descendants_keep_every_edge_even_when_the_keys_are_private() {
    let mut from = source();
    let mut to = recipient();
    let child = exits(&mut source()).clone();
    let selection = exits(&mut recipient()).clone();
    exits(&mut from)
        .items
        .as_mut()
        .unwrap()
        .insert("segments".into(), child);
    exits(&mut to)
        .items
        .as_mut()
        .unwrap()
        .insert("segments".into(), selection);
    let mut v = rows();
    for row in v.as_array_mut().unwrap() {
        for exit in row["exits"].as_array_mut().unwrap() {
            exit["segments"] = json!([{"gate":"one","open":true}]);
        }
    }
    let before = project(&from, Some(&v), &to, AT).unwrap().unwrap();
    let mut expected = path("A", "2");
    expected.push(("segments".into(), "one".into()));
    assert_eq!(before.descendants["exits.segments"][1], expected);
    v[0]["exits"][1]["segments"][0]["gate"] = json!("two");
    let after = project(&from, Some(&v), &to, AT).unwrap().unwrap();
    assert_eq!(before.value, after.value);
    assert_ne!(before.descendants, after.descendants);
    assert!(after
        .verify_paths(&before.paths, &before.descendants, AT)
        .is_err());
}

#[test]
fn flatten_accounts_for_canonical_output_bytes_before_copying_a_repeated_parent() {
    let mut input = rows();
    input[0]["privateNote"] = json!("\\Ω\n\t");
    let columns = Index::from([
        ("note".into(), "parent.privateNote".into()),
        ("exit".into(), "child.gate".into()),
    ]);
    let run = |ceiling| flatten(&source(), &input, "exits", &columns, 6, ceiling, AT);
    let expected = run(4096).unwrap().value;
    let length = canonicalize_json(&expected).unwrap().len() as u32;
    assert_eq!(run(length).unwrap().value, expected);
    assert!(run(length - 1).is_err());
}

#[test]
fn existing_flat_each_can_still_project_a_literal_capable_outer_field() {
    // The local map copies the top-level flag, even though an authored row
    // declaration cannot itself introduce constants.
    let mut files = crate::load(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/flow/examples/classify"),
    )
    .unwrap()
    .sources()
    .clone();
    let provider = files
        .get_mut("contracts/providers/breg.inventory.json")
        .unwrap();
    let mut export: Value = serde_json::from_slice(provider).unwrap();
    export["events"]["list_ready"]["fields"]["flag"] = json!({
        "type":"boolean","basis":"confirmed","constant":true
    });
    *provider = serde_json::to_vec(&export).unwrap();
    let process = files.get_mut("processes/service.bpmn").unwrap();
    let mut xml = String::from_utf8(process.clone()).unwrap();
    xml.replace_range(
        xml.find("<flow:decision ").unwrap()..xml.find("</flow:each>").unwrap(),
        r#"<flow:input name="flag" from="start.flag"/>
        <flow:prepare><flow:input name="passed" from="outer.flag"/>
        <flow:project name="copy" from="passed"/></flow:prepare>"#,
    );
    *process = xml.into_bytes();
    files.remove("decisions/inspection_class.dmn");
    let manifest = files.get_mut("flow.yaml").unwrap();
    *manifest = String::from_utf8(manifest.clone())
        .unwrap()
        .replace("decisions: [decisions/inspection_class.dmn]", "")
        .into_bytes();
    let project = crate::load_sources(files).unwrap();
    let input = json!({"visits":[{"id":"one","finding":"clear"}],"flag":true});
    let start = project.plan.begin("test", "classify", &input, 0).unwrap();
    let result = project
        .plan
        .decide(&start, 0, crate::Stimulus::Wake)
        .unwrap()
        .state
        .progress;
    assert_eq!(result.values["classes.items"], json!([{"copy":true}]));
}

#[test]
fn nested_export_requires_the_new_version_and_identifiable_descendants() {
    fn approved(field: Field, v2: bool) -> bool {
        let mut provider = json!({"apiVersion": if v2 { "id.registrystack.org/formats/flow/provider/v1alpha2" } else {"id.registrystack.org/formats/flow/provider/v1alpha1"},"kind":"FlowProvider",
            "provider":"test.premises","version":"1","requests":{"inspect":{"version":"1","fields":{"buildings":field}}}});
        if !v2 {
            provider["capabilityVersion"] = json!(2);
        }
        let bytes = serde_json::to_vec(&provider).unwrap();
        crate::verify_provider(
            &bytes,
            "test.premises",
            &registry_platform_config::sha256_uri(&bytes),
        )
        .is_ok()
    }
    assert!(approved(source(), true));
    assert!(!approved(source(), false));
    let mut invalid = source();
    invalid
        .items
        .as_mut()
        .unwrap()
        .get_mut("exits")
        .unwrap()
        .identity = None;
    assert!(!approved(invalid, true));
}

#[test]
fn nested_prepare_forwards_private_key_paths_even_when_selection_hides_every_key() {
    use crate::{local::execute_with_paths, Progress};
    let project =
        crate::load(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/nested_prepare"))
            .unwrap();
    let plan = &project.plan;
    let process = &plan.processes["inspect"];
    let mut observed = Index::from([(
        "start.buildings".into(),
        json!([
            {"building":"B", "exits":[{"exit":"2","accessible":false},{"exit":"1","accessible":true}]},
            {"building":"C", "exits":[]},
            {"building":"A", "exits":[{"exit":"1","accessible":true}]}
        ]),
    )]);
    let mut progress = Progress::default();
    let mut paths = Index::new();
    for id in ["prep", "groups", "selected"] {
        let (values, keys) = execute_with_paths(
            plan,
            process,
            &process.steps[id],
            &observed,
            &mut progress,
            &paths,
            (id, None),
        )
        .unwrap();
        paths.extend(keys);
        observed.extend(values.into_iter().map(|(k, v)| (format!("{id}.{k}"), v)));
    }
    assert_eq!(
        paths["prep.exitRows"],
        [path("B", "2"), path("B", "1"), path("A", "1")]
    );
    assert_eq!(
        paths["groups.byBuilding"],
        ["B", "C", "A"].map(|b| vec![(String::new(), b.into())])
    );
    for key in ["groups.byBuilding.open", "selected.open"] {
        assert_eq!(paths[key], [path("B", "1"), path("A", "1")]);
    }
    assert_eq!(
        observed["selected.open"],
        json!([{"accessible":true},{"accessible":true}])
    );
    assert!(progress.calls.is_empty() && progress.values.is_empty());
    paths.get_mut("prep.exitRows").unwrap().pop();
    assert!(execute_with_paths(
        plan,
        process,
        &process.steps["selected"],
        &observed,
        &mut progress,
        &paths,
        ("selected", None),
    )
    .is_err());
}
