// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use registry_platform_canonical_json::canonicalize_json;
use serde_json::json;

use super::generate::{
    artifact, compile, covered, Rehearsal, ACCESS_INVENTORY, EFFECTIVE_MODEL, REQUESTS,
};
use super::*;
use crate::artifacts::sanitized_effective_model;
use crate::compiler::CompileProfile;
use crate::model::CompiledRegistry;

const REGISTRATION: &str =
    "products/platform/examples/service-previews/business-registration/project";
const PROFILE: &str = "/recordTypes/business/accessProfiles/business-registrar";

/// Every project in the repository.
static PROJECTS: LazyLock<Vec<(String, CompiledRegistry)>> = LazyLock::new(|| {
    let projects = repository_projects().into_iter().map(|project| {
        let compiled = authoring(&repository().join(&project));
        (project, compiled)
    });
    projects.collect()
});

/// Their effective models.
static MODELS: LazyLock<Vec<(String, Value)>> = LazyLock::new(|| {
    let models = PROJECTS.iter().map(|(project, compiled)| {
        let model = artifact(compiled, EFFECTIVE_MODEL).unwrap();
        (project.clone(), model)
    });
    models.collect()
});

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn committed() -> Coverage {
    serde_json::from_str(include_str!("coverage.json")).unwrap()
}

fn authoring(directory: &Path) -> CompiledRegistry {
    compile(directory, CompileProfile::Authoring).unwrap()
}

/// What the gate says about the package of `compiled`.
fn unproven(compiled: &CompiledRegistry) -> Vec<String> {
    unproven_members(
        &artifact(compiled, EFFECTIVE_MODEL).unwrap(),
        &artifact(compiled, ACCESS_INVENTORY).unwrap(),
    )
}

fn registration() -> Value {
    Rehearsal::read(&repository())
        .unwrap()
        .projects
        .iter()
        .find(|project| project.path == REGISTRATION)
        .expect("the project is listed")
        .effective_model(&repository())
        .unwrap()
}

/// The coverage that requests for every entry of `model` would give.
fn all_of(model: &Value, shape: ModelShape) -> Coverage {
    let entries = shape.uses(model).entries.into_keys();
    Coverage {
        covered: entries.map(|entry| (entry, Vec::new())).collect(),
        model: shape,
    }
}

/// What requests for all of the registration model leave open after `edit`.
fn after(edit: impl FnOnce(&mut Value)) -> Vec<String> {
    let mut model = registration();
    let coverage = all_of(&model, committed().model);
    edit(&mut model);
    coverage.unproven_members(&model)
}

fn at<'a>(model: &'a mut Value, place: &str) -> &'a mut Value {
    model
        .pointer_mut(place)
        .unwrap_or_else(|| panic!("the model has {place}"))
}

fn member<'a>(model: &'a mut Value, place: &str) -> &'a mut Map<String, Value> {
    at(model, place).as_object_mut().expect("an object")
}

#[test]
fn a_project_with_statistics_is_not_proven_and_names_their_places() {
    let unproven = unproven(&authoring(
        &repository().join("products/breg/acceptance/facility"),
    ));

    assert!(
        unproven.contains(&"/statisticalDatasets/*/measures/[]/type: count".to_owned()),
        "{unproven:#?}"
    );
}

#[test]
fn each_listed_project_is_proven() {
    for project in Rehearsal::read(&repository()).unwrap().projects {
        let compiled = project.compile(&repository()).unwrap();

        assert_eq!(unproven(&compiled), Vec::<String>::new(), "{}", project.id);
    }
}

/// The gate reads two files of a package. The registry says by name which of its
/// parts stand in the first one.
#[test]
fn the_effective_model_holds_every_part_that_the_registry_names_for_it() {
    for (project, compiled) in &*PROJECTS {
        let named = sanitized_effective_model(&compiled.effective_model()).unwrap();
        let file = compiled.artifacts().get(EFFECTIVE_MODEL).unwrap();

        assert!(
            canonicalize_json(&named).unwrap() == file.bytes,
            "{project}: a part is missing in the effective model"
        );
    }
}

#[test]
fn a_service_that_may_check_mandates_is_not_proven() {
    let project = repository().join("products/breg/acceptance/release-rebuild-mandates");
    let source = std::fs::read_to_string(project.join("registry.yaml")).unwrap();
    let with_checker = source.replacen(
        "\naccessProfiles:\n",
        "\naccessProfiles:\n  mandate-checker:\n    label: Mandate checker\n    \
         description: A service that asks whether a person holds a mandate.\n    \
         actorKind: service\n    requesterClients: [mandate-desk]\n    \
         principalClaim: sub\n    requiredScopes: [\"registry:mandates:check\"]\n    \
         permissions:\n      mandateChecks: [mandate]\n",
        1,
    );
    let changed = tempfile::tempdir().unwrap();
    std::fs::write(changed.path().join("registry.yaml"), with_checker).unwrap();

    assert_eq!(unproven(&authoring(&project)), Vec::<String>::new());
    let unproven = unproven(&authoring(changed.path()));
    assert_eq!(unproven, ["/accessInventory/mandateChecks"]);
    assert_eq!(features(&unproven), ["right to check mandates"]);
}

#[test]
fn an_unknown_part_of_the_access_inventory_is_not_proven() {
    for (inventory, expected) in [
        (json!({"entries": [{}]}), Vec::new()),
        (json!({"entries": [], "mandateChecks": []}), Vec::new()),
        (
            json!({"entries": [], "canary": []}),
            vec!["/accessInventory: (unknown members or values)"],
        ),
        (json!([]), vec!["/accessInventory: (unknown value)"]),
    ] {
        assert_eq!(
            unproven_rights(&inventory).into_iter().collect::<Vec<_>>(),
            expected,
            "{inventory}"
        );
    }
}

/// Two routes may share one entry, as the list of revisions and one revision
/// do, and a route that the server has by itself has none. The OpenAPI document
/// lists every route.
#[test]
fn a_proven_project_has_no_route_that_no_request_asks() {
    let mut routes = BTreeSet::new();
    for (_, compiled) in &*PROJECTS {
        if !unproven(compiled).is_empty() {
            continue;
        }
        let document = artifact(compiled, "generated/openapi.json").unwrap();
        for (path, methods) in document["paths"].as_object().unwrap() {
            let steps = steps_without_name(path);
            // HEAD gives the answer of GET without its body.
            let methods = methods.as_object().unwrap().keys();
            routes.extend(
                methods
                    .filter(|method| *method != "head")
                    .map(|method| (method.to_uppercase(), steps.clone())),
            );
        }
    }
    assert!(!routes.is_empty(), "no project is proven");

    for project in Rehearsal::read(&repository()).unwrap().projects {
        for request in project.requests {
            let asked = steps_without_name(request.send.path.split('?').next().unwrap());
            routes.retain(|(method, steps)| {
                *method != request.send.method
                    || steps.len() != asked.len()
                    || steps
                        .iter()
                        .zip(&asked)
                        .any(|(step, asked)| step != asked && !step.starts_with('{'))
            });
        }
    }
    let routes = routes
        .iter()
        .map(|(method, steps)| format!("{method} {}", steps.join("/")))
        .collect::<Vec<_>>();
    assert!(
        routes.is_empty(),
        "The upgrade rehearsal compares no answer of these routes. Add a request for each \
         of them to {REQUESTS}. `*` stands for any name: {routes:#?}"
    );
}

/// The steps of a route, with `*` for the name that the package gives it.
fn steps_without_name(path: &str) -> Vec<String> {
    let mut steps = path.split('/').map(str::to_owned).collect::<Vec<_>>();
    let holder = steps.get(2).map(String::as_str);
    let named = ["actions", "external-views", "records", "statistics"];
    if holder.is_some_and(|holder| named.contains(&holder)) {
        if let Some(name) = steps.get_mut(3) {
            let verb = name.find(':').unwrap_or(name.len());
            name.replace_range(..verb, "*");
        }
    }
    steps
}

#[test]
fn a_project_is_not_proven_while_no_request_exercises_it() {
    assert!(!Coverage {
        covered: BTreeMap::new(),
        ..committed()
    }
    .unproven_members(&registration())
    .is_empty());
}

#[test]
fn the_answer_holds_no_name_or_value_of_the_project() {
    let unproven = after(|model| {
        let mut profile = at(model, PROFILE).clone();
        for (name, value) in [
            ("id", json!("canary-id")),
            ("principalClaim", json!("canary-claim")),
            ("actorKind", json!("canary-word")),
            ("requiredScopes", json!(["canary-scope"])),
            ("canaryMember", json!({"canary-key": "canary-value"})),
        ] {
            profile[name] = value;
        }
        member(model, "/recordTypes/business/accessProfiles")
            .insert("canary-profile".to_owned(), profile);
        let record = at(model, "/recordTypes/business").clone();
        member(model, "/recordTypes").insert("canary-record".to_owned(), record);
        member(model, "/physicalNames/entities/business/fields")
            .insert("canary-field".to_owned(), json!({"canary": 1}));
    });

    assert_eq!(
        unproven,
        [
            "/physicalNames/entities/*/fields/*: (unknown value)",
            "/recordTypes/*/accessProfiles/*/actorKind: (unknown value)",
            "/recordTypes/*/accessProfiles/*/principalClaim",
            "/recordTypes/*/accessProfiles/*: (unknown members or values)",
        ]
    );
}

#[test]
fn every_answer_is_made_of_words_of_the_model() {
    fn words_of<'a>(shape: &'a Shape, into: &mut BTreeSet<&'a str>) {
        match shape {
            Shape::Words(words) => into.extend(words.iter().map(String::as_str)),
            Shape::List(shape) | Shape::Map(shape) => words_of(shape, into),
            Shape::OneOf(shapes) => shapes.iter().for_each(|shape| words_of(shape, into)),
            Shape::Members(members) => {
                into.extend(members.keys().map(String::as_str));
                members.values().for_each(|shape| words_of(shape, into));
            }
            _ => {}
        }
    }
    let mut known = BTreeSet::from([
        "", "*", "[]", "{}", "absent", "null", "true", "false", "one", "several",
    ]);
    known.extend(TWO_VALUES.iter().map(|(_, _, value, _)| *value));
    let committed = committed();
    for shape in committed.model.types.values() {
        words_of(shape, &mut known);
    }

    for (project, compiled) in &*PROJECTS {
        for entry in unproven(compiled) {
            let (path, value) = entry.split_once(": ").unwrap_or((&entry, ""));
            assert!(
                path.split('/').all(|step| known.contains(step))
                    && (known.contains(value) || value.starts_with('(')),
                "{project}: {entry}"
            );
        }
    }
}

#[test]
fn an_unknown_member_is_not_proven() {
    let unproven = after(|model| {
        member(model, PROFILE).insert("laterMember".to_owned(), json!(true));
    });

    assert_eq!(
        unproven,
        ["/recordTypes/*/accessProfiles/*: (unknown members or values)"]
    );
}

#[test]
fn an_unknown_word_is_not_proven() {
    let unproven = after(|model| *at(model, &format!("{PROFILE}/actorKind")) = json!("later"));

    assert_eq!(
        unproven,
        ["/recordTypes/*/accessProfiles/*/actorKind: (unknown value)"]
    );
}

#[test]
fn another_text_is_not_proven_unless_its_member_is_free() {
    // `abi` is plain text in the model types.
    let unproven = after(|model| {
        let actions = at(model, "/actionInventory/actions")
            .as_array_mut()
            .unwrap();
        let action = actions
            .iter_mut()
            .find(|action| action.get("handler").is_some())
            .unwrap();
        action["handler"]["abi"] = json!("later");
        action["handler"]["id"] = json!("later");
    });

    assert_eq!(
        unproven,
        ["/actionInventory/actions/[]/handler/abi: (another value)"]
    );
}

#[test]
fn a_boolean_that_turns_true_is_not_proven() {
    let unproven = after(|model| *at(model, &format!("{PROFILE}/allowDataExport")) = json!(true));

    assert_eq!(
        unproven,
        ["/recordTypes/*/accessProfiles/*/allowDataExport: true"]
    );
}

#[test]
fn a_number_that_the_engine_sets_is_not_proven_with_another_value() {
    let unproven =
        after(|model| *at(model, "/actionInventory/actions/0/maximumTargets") = json!(17));

    assert_eq!(
        unproven,
        ["/actionInventory/actions/[]/maximumTargets: (another value)"]
    );
}

#[test]
fn a_member_that_is_left_out_is_not_proven() {
    let unproven = after(|model| {
        member(model, PROFILE).remove("requesterClients");
    });

    assert_eq!(
        unproven,
        ["/recordTypes/*/accessProfiles/*/requesterClients: absent"]
    );
}

#[test]
fn an_engine_name_counts_where_the_author_may_choose_a_name() {
    let unproven = after(|model| {
        *at(model, &format!("{PROFILE}/requiredScopes/0")) = json!("registry:recipients");
    });

    assert_eq!(
        unproven,
        ["/recordTypes/*/accessProfiles/*/requiredScopes/[]: (another value)"]
    );
}

#[test]
fn the_committed_requests_give_the_committed_coverage() {
    let committed = committed();
    let covered = covered(
        &Rehearsal::read(&repository()).unwrap(),
        &committed.model,
        |project| project.effective_model(&repository()),
    )
    .unwrap();

    assert_eq!(
        committed.covered, covered,
        "write coverage.json again as products/breg/AGENTS.md says"
    );
}

#[cfg(feature = "schema")]
#[test]
fn the_committed_file_matches_the_model_types() {
    assert_eq!(
        include_str!("coverage.json"),
        generate::coverage_file(&repository()).unwrap(),
        "write coverage.json again as products/breg/AGENTS.md says"
    );
}

/// The model types describe what the compiler writes, for every project in the
/// repository. Only an Evidence definition belongs to another product.
#[test]
fn the_model_types_describe_every_project_of_the_repository() {
    let committed = committed();
    let mut not_described = BTreeSet::new();
    for (_, model) in &*MODELS {
        not_described.extend(committed.model.uses(model).unknown);
    }

    assert_eq!(
        not_described.into_iter().collect::<Vec<_>>(),
        ["/actionInventory/actions/[]/evidence/[]/definition: (not described)"]
    );
}

#[test]
fn every_listed_value_is_one_that_a_project_of_the_repository_uses() {
    let committed = committed();
    let models = MODELS
        .iter()
        .map(|(_, model)| (model, committed.model.uses(model).unknown))
        .collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    let mut unused = Vec::new();
    for (holder, members) in [NAMES, FREE_VALUES, ENGINE_VALUES].concat() {
        for member in members {
            assert!(
                seen.insert((holder, member)),
                "{holder}.{member} is there twice"
            );
            // Without the member's shape, a project that uses it no longer fits.
            let changed = without(&committed.model, holder, member);
            if models
                .iter()
                .all(|(model, unknown)| changed.uses(model).unknown == *unknown)
            {
                unused.push(format!("{holder}.{member}"));
            }
        }
    }
    assert_eq!(unused, Vec::<String>::new(), "no project uses these");
}

/// `model` with a member that it no longer describes.
fn without(model: &ModelShape, holder: &str, member: &str) -> ModelShape {
    fn forget(shape: &mut Shape, member: &str) -> bool {
        match shape {
            Shape::Members(members) => {
                let mut found = false;
                for (name, shape) in members {
                    if name == member {
                        *shape = Shape::NotDescribed;
                        found = true;
                    } else {
                        found |= forget(shape, member);
                    }
                }
                found
            }
            Shape::List(shape) | Shape::Map(shape) => forget(shape, member),
            Shape::OneOf(shapes) => {
                // Every form, also after the first that has the member.
                let mut found = false;
                for shape in shapes {
                    found |= forget(shape, member);
                }
                found
            }
            _ => false,
        }
    }
    let mut types = model.types.clone();
    let shape = types
        .get_mut(holder)
        .unwrap_or_else(|| panic!("the model has no type {holder}"));
    assert!(forget(shape, member), "{holder} has no member {member}");
    ModelShape {
        root: model.root.clone(),
        types,
    }
}

#[test]
fn every_other_listed_member_is_a_member_of_the_model() {
    let committed = committed();
    for (holder, member, ..) in TWO_VALUES {
        without(&committed.model, holder, member);
    }
    for list in [
        ANSWER_FILTERS,
        CLAIMS,
        COMPARED_TYPES,
        COUNTED_LISTS,
        EVENT_FILTERS,
        LABELS,
        LIMITS,
        RESTRICTIONS,
    ] {
        let mut seen = BTreeSet::new();
        for (holder, members) in list {
            for member in *members {
                assert!(
                    seen.insert((holder, member)),
                    "{holder}.{member} is there twice"
                );
                without(&committed.model, holder, member);
            }
        }
    }
}

/// The members of each form that one type allows.
fn members_of<'a>(shape: &'a Shape, into: &mut Vec<&'a BTreeMap<String, Shape>>) {
    match shape {
        Shape::Members(members) => {
            into.push(members);
            members.values().for_each(|shape| members_of(shape, into));
        }
        Shape::List(shape) | Shape::Map(shape) => members_of(shape, into),
        Shape::OneOf(shapes) => shapes.iter().for_each(|shape| members_of(shape, into)),
        _ => {}
    }
}

/// A rule whose members were all names would be covered by any request.
#[test]
fn a_request_must_name_something_of_every_type_that_decides_access() {
    for (holder, shape) in &committed().model.types {
        if TYPES_WITHOUT_ACCESS.contains(&holder.as_str()) {
            continue;
        }
        let mut found = Vec::new();
        members_of(shape, &mut found);
        for members in found {
            assert!(
                members.keys().any(|member| {
                    let place = [(holder.as_str(), shape)];
                    ![NAMES, ENGINE_VALUES, LABELS]
                        .iter()
                        .any(|list| listed(list, &place, member))
                }),
                "{holder} has only names: {:?}",
                members.keys()
            );
        }
    }
}

#[test]
fn a_label_does_not_count_and_a_title_field_does() {
    let unproven = after(|model| {
        let display = member(model, "/actionInventory/actions/0/display");
        display.remove("label");
        display.insert("description".to_owned(), json!("Another text."));
    });
    assert_eq!(unproven, Vec::<String>::new());

    let unproven = after(|model| {
        member(model, "/actionInventory/actions/0/display")
            .insert("titleField".to_owned(), json!("name"));
    });
    assert_eq!(unproven, ["/actionInventory/actions/[]/display/titleField"]);
}

#[test]
fn a_label_in_several_languages_does_not_count() {
    let project = repository().join("products/breg/acceptance/facility");
    let mut model = artifact(&authoring(&project), EFFECTIVE_MODEL).unwrap();
    let committed = committed();
    let mut titles = |title: Value| {
        *at(&mut model, "/manifestProjection/catalog/title") = title;
        let mut unproven = committed.unproven_members(&model);
        unproven.retain(|entry| entry.starts_with("/manifestProjection/catalog/title"));
        unproven
    };

    assert_eq!(titles(json!("One")), Vec::<String>::new());
    assert_eq!(
        titles(json!({"en": "One", "fr": "Un"})),
        Vec::<String>::new()
    );
    assert_eq!(
        titles(json!({"en": 1})),
        ["/manifestProjection/catalog/title/*: (unknown value)"]
    );
}

#[test]
fn the_features_have_the_names_that_an_operator_knows() {
    let entries = [
        "/: (unknown members or values)",
        "/actionInventory/actions/[]/execution/proposal/permissions/[]/actorKind: human",
        "/manifestProjection/catalog/baseUrl",
        "/manifestProjection/classificationCeiling: internal",
        "/queryInventory/operations/[]/filterFields/[]/operators/[]: contains",
        "/queryInventory/operations/[]/kind: list",
        "/recordTypes/*/accessProfiles/*/actorKind: absent",
        "/recordTypes/*/accessProfiles/*/operations/[]: patch",
        "/recordTypes/*/accessProfiles/*/principalClaim",
        "/recordTypes/*/fields/*/fieldType/precision: (another value)",
        "/recordTypes/*/fields/*/fieldType/type: date",
    ]
    .map(str::to_owned);

    assert_eq!(
        features(&entries),
        [
            "Proposals",
            "actor kind (not set)",
            "catalogue projection",
            "field type (date)",
            "field types",
            "filter (contains)",
            "operation (patch)",
            "parts that this release does not know",
            "principal claim",
            "queries",
        ]
    );
}

#[test]
fn every_part_of_the_model_has_the_name_of_a_feature() {
    let committed = committed();
    let types = &committed.model.types;
    let mut seen = BTreeSet::new();
    for (member, _) in FEATURES {
        assert!(seen.insert(*member), "{member} is there twice");
        // The access inventory has this one.
        let elsewhere = *member == "mandateChecks";
        assert!(
            elsewhere
                || types.values().any(|shape| {
                    let mut forms = Vec::new();
                    members_of(shape, &mut forms);
                    forms.iter().any(|members| members.contains_key(*member))
                }),
            "the model has no member {member}"
        );
    }
    let mut parts = Vec::new();
    members_of(&types[&committed.model.root], &mut parts);
    for member in parts[0].keys() {
        assert!(
            FEATURES.iter().any(|(named, _)| named == member),
            "{member}"
        );
    }
}

#[test]
fn every_type_without_access_is_a_type_of_the_model() {
    let committed = committed();
    let mut seen = BTreeSet::new();
    for name in TYPES_WITHOUT_ACCESS {
        assert!(seen.insert(name), "{name} is there twice");
        assert!(committed.model.types.contains_key(*name), "{name}");
    }
}

/// One small model with names, values that decide access and one that does not.
mod requests {
    use super::*;

    const SHAPE: &str = r#"{
        "root": "Model",
        "types": {
            "Model": {"members": {
                "limits": {"type": "CompiledPlanFunctionLimits"},
                "names": {"type": "EffectiveModel"},
                "profile": {"type": "AccessProfileSource"}
            }},
            "AccessProfileSource": {"members": {
                "allowCount": "boolean",
                "id": "text",
                "mode": {"words": ["first", "second"]},
                "readPaths": {"list": "text"},
                "requireAccessReason": "boolean",
                "taskGrant": {"one-of": ["null", "text"]}
            }},
            "CompiledPlanFunctionLimits": {"members": {"maximumOperations": "number"}},
            "EffectiveModel": {"members": {"registryId": "text", "version": "text"}}
        }
    }"#;

    /// The entries that any allowed request exercises.
    const IMPLIED: [&str; 3] = ["/names/registryId", "/names/version", "/profile/id"];

    fn shape() -> ModelShape {
        serde_json::from_str(SHAPE).unwrap()
    }

    fn sample() -> Value {
        json!({
            "profile": {
                "allowCount": false,
                "id": "sample",
                "mode": "first",
                "readPaths": [],
                "requireAccessReason": false,
                "taskGrant": null
            },
            "names": {"registryId": "sample", "version": "1.0.0"},
            "limits": {"maximumOperations": 5}
        })
    }

    fn coverage_of(
        shape: &ModelShape,
        model: &Value,
        requests: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, String> {
        let source = format!(
            "projects:\n  - id: sample\n    path: sample\n    requests:{}\n",
            if requests.is_empty() { " []" } else { requests }
        );
        covered(&Rehearsal::parse(source.as_bytes())?, shape, |_| {
            Ok(model.clone())
        })
    }

    fn coverage(requests: &str) -> Result<Vec<String>, String> {
        coverage_of(&shape(), &sample(), requests).map(|covered| covered.into_keys().collect())
    }

    /// What the requests cover beside the [`IMPLIED`] entries.
    fn named(requests: &str) -> Vec<String> {
        let mut covered = coverage(requests).unwrap();
        covered.retain(|entry| !IMPLIED.contains(&entry.as_str()));
        covered
    }

    fn request(id: &str, outcome: &str, exercises: &[&str]) -> String {
        format!(
            "\n      - id: {id}\n        outcome: {outcome}\n        send: {{profile: p, method: GET, path: /v1/x, body: {{}}}}\n        exercises: {}",
            json!(exercises)
        )
    }

    /// An allowed and a refused request that exercise the same.
    fn both(exercises: &[&str]) -> String {
        request("reads", "allowed", exercises) + &request("is-refused", "refused", exercises)
    }

    fn refusal(requests: &str) -> String {
        coverage(requests).unwrap_err()
    }

    #[test]
    fn an_entry_without_a_request_is_not_covered() {
        assert_eq!(coverage("").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn any_allowed_request_exercises_the_names() {
        assert_eq!(
            coverage(&request("reads", "allowed", &[])).unwrap(),
            IMPLIED
        );
        assert_eq!(
            coverage(&request("is-refused", "refused", &[])).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_name_that_the_engine_knows_needs_its_own_request() {
        let mut model = sample();
        model["profile"]["id"] = json!("sub");
        let entry = "/profile/id: \"sub\"";
        let covered = |requests: &str| {
            coverage_of(&shape(), &model, requests)
                .unwrap()
                .contains_key(entry)
        };

        assert!(!covered(&both(&[])));
        assert!(covered(&both(&[entry])));
    }

    #[test]
    fn an_access_entry_needs_an_allowed_and_a_refused_request() {
        let entry = "/profile/mode: first";

        assert_eq!(
            named(&request("reads", "allowed", &[entry])),
            Vec::<String>::new()
        );
        assert_eq!(named(&both(&[entry])), [entry]);
    }

    #[test]
    fn an_entry_without_access_needs_one_allowed_request() {
        assert_eq!(
            named(&request("reads", "allowed", &["/limits/**"])),
            ["/limits/maximumOperations"]
        );
    }

    #[test]
    fn unused_stands_for_what_is_left_out_empty_or_false() {
        let unused = "/profile/**: unused";

        // `mode` has a value. Without `requireAccessReason` and `taskGrant`,
        // more callers may use the profile.
        assert_eq!(
            named(&both(&[unused])),
            ["/profile/allowCount: false", "/profile/readPaths: []"]
        );
        assert_eq!(
            named(&request("reads", "allowed", &[unused])),
            Vec::<String>::new()
        );
        assert_eq!(
            refusal(&request("is-refused", "refused", &[unused])),
            "project sample: only refused requests exercise /profile/allowCount: false\n\
             project sample: only refused requests exercise /profile/readPaths: []"
        );
    }

    #[test]
    fn an_entry_that_only_a_shorthand_covers_must_be_named_the_first_time() {
        let answer = |exercises: &[&str], committed: &[&str]| {
            let source = format!(
                "projects:\n  - id: sample\n    path: sample\n    requests:{}\n",
                both(exercises)
            );
            let rehearsal = Rehearsal::parse(source.as_bytes()).unwrap();
            let covered = covered(&rehearsal, &shape(), |_| Ok(sample())).unwrap();
            let committed = committed.iter().map(|entry| ((*entry).to_owned(), vec![]));
            rehearsal.names_what_is_not_in(&committed.collect(), &covered)
        };
        let count = "/profile/allowCount: false";
        let others = ["/profile/readPaths: []"];

        let refusal = answer(&["/profile/**: unused"], &others).unwrap_err();
        assert!(
            refusal.starts_with(
                "/profile/allowCount: false is not in coverage.json yet, and only a /** line of \
                 sample/is-refused, sample/reads covers it."
            ) && refusal.lines().count() == 1,
            "{refusal}"
        );
        assert_eq!(answer(&["/profile/**: unused", count], &others), Ok(()));
        assert_eq!(
            answer(&["/profile/**: unused"], &[count, others[0]]),
            Ok(())
        );
    }

    #[test]
    fn a_member_of_a_later_release_is_not_covered_by_unused() {
        let requests = both(&["/profile/**: unused", "/profile/mode: first"]);
        let committed = coverage_of(&shape(), &sample(), &requests).unwrap();
        let later = |shape_of_member: &Value| {
            let mut shape: Value = serde_json::from_str(SHAPE).unwrap();
            shape["types"]["AccessProfileSource"]["members"]["later"] = shape_of_member.clone();
            serde_json::from_value::<ModelShape>(shape).unwrap()
        };

        for (member, value, entry) in [
            (json!("text"), None, "/profile/later: absent"),
            (
                json!("boolean"),
                Some(json!(false)),
                "/profile/later: false",
            ),
            (
                json!({"list": "text"}),
                Some(json!([])),
                "/profile/later: []",
            ),
            (
                json!({"map": "text"}),
                Some(json!({})),
                "/profile/later: {}",
            ),
            (
                json!({"one-of": ["null", "text"]}),
                Some(json!(null)),
                "/profile/later: null",
            ),
        ] {
            let mut model = sample();
            if let Some(value) = value {
                model["profile"]["later"] = value;
            }
            let shape = later(&member);

            // The generator writes a line for it, and the committed file has
            // none yet.
            let mut written = coverage_of(&shape, &model, &requests).unwrap();
            assert!(written.remove(entry).is_some(), "{entry}");
            assert_eq!(written, committed);

            let gate = Coverage {
                covered: committed.clone(),
                model: shape,
            };
            let unproven = gate.unproven_members(&model);
            assert!(unproven.contains(&entry.to_owned()), "{unproven:?}");
        }
    }

    #[test]
    fn an_entry_that_only_refused_requests_exercise_is_refused() {
        assert_eq!(
            refusal(&request("is-refused", "refused", &["/names/registryId"])),
            "project sample: only refused requests exercise /names/registryId"
        );
    }

    #[test]
    fn an_entry_that_the_project_does_not_use_is_refused() {
        for entry in [
            "/profile/mode: second",
            "/profile/mode",
            "/recipients/**",
            "/names/**: unused",
        ] {
            assert_eq!(
                refusal(&request("reads", "allowed", &[entry])),
                format!(
                    "project sample: request reads exercises {entry}, which stands for nothing that the project uses"
                )
            );
        }
    }

    #[test]
    fn a_wildcard_over_an_access_entry_is_refused() {
        assert_eq!(
            refusal(&request("reads", "allowed", &["/profile/**"])),
            "project sample: request reads exercises /profile/**, but /profile/allowCount: false decides access and must be named"
        );
    }

    #[test]
    fn a_repeated_request_or_project_is_refused() {
        let twice = request("reads", "allowed", &[]).repeat(2);
        assert_eq!(
            refusal(&twice),
            "project sample: request reads is listed twice"
        );

        let projects =
            "projects:\n".to_owned() + &"  - {id: sample, path: sample, requests: []}\n".repeat(2);
        assert_eq!(
            covered(
                &Rehearsal::parse(projects.as_bytes()).unwrap(),
                &shape(),
                |_| Ok(sample())
            )
            .unwrap_err(),
            "project sample is listed twice"
        );
    }

    #[test]
    fn a_request_that_the_rehearsal_cannot_send_is_refused() {
        let incomplete = request("reads", "allowed", &[]).replace("method: GET, ", "");

        let refusal = refusal(&incomplete);
        assert!(
            refusal.starts_with(REQUESTS) && refusal.contains("missing field `method`"),
            "{refusal}"
        );
    }

    #[test]
    fn a_model_that_its_types_do_not_describe_is_refused() {
        assert_eq!(
            coverage_of(&shape(), &json!({"later": 1}), "").unwrap_err(),
            "project sample: the model types do not describe /: (unknown members or values)"
        );
    }
}

/// One small model with members of the reviewed lists.
mod lists {
    use super::*;

    const SHAPE: &str = r#"{
        "root": "Model",
        "types": {
            "Model": {"members": {
                "action": {"type": "CompiledActionAccessEntry"},
                "attempts": {"type": "CompiledProposalApplication"},
                "field": {"type": "CompiledField"},
                "guard": {"type": "CompiledCommitGuard"},
                "hook": {"type": "CompiledHookSource"},
                "input": {"type": "CompiledActionInput"},
                "policy": {"type": "PolicySelection"},
                "profile": {"type": "AccessProfileSource"},
                "when": {"type": "Predicate"},
                "write": {"type": "CompiledPlanFunctionWrite"},
                "zone": {"type": "EffectiveModel"}
            }},
            "AccessProfileSource": {"members": {
                "id": "text",
                "principalClaim": "text",
                "readableFields": {"list": "text"},
                "requiredFilters": {"list": {"list": "text"}},
                "requiredScopes": {"list": "text"},
                "rowBoundaries": {"list": {"type": "RowBoundarySource"}}
            }},
            "CompiledActionAccessEntry": {"members": {"defaultProfileId": "text"}},
            "CompiledActionInput": {"members": {
                "fieldType": {"type": "FieldTypeSource"},
                "pattern": "text"
            }},
            "CompiledCommitGuard": {"members": {
                "fieldTypes": {"map": {"type": "FieldTypeSource"}}
            }},
            "CompiledField": {"members": {
                "fieldType": {"type": "FieldTypeSource"},
                "pattern": "text"
            }},
            "CompiledHookSource": {"members": {"projection": {"list": "text"}}},
            "CompiledPlanFunctionWrite": {"members": {
                "fieldTypes": {"map": {"type": "FieldTypeSource"}}
            }},
            "CompiledProposalApplication": {"members": {"maximumAttempts": "number"}},
            "EffectiveModel": {"members": {"timezone": {"one-of": ["null", "text"]}}},
            "FieldTypeSource": {"members": {
                "maximumLength": "number",
                "minimumLength": "number"
            }},
            "PolicySelection": {"members": {
                "id": "text",
                "version": {"one-of": ["null", "text"]}
            }},
            "Predicate": {"members": {"equals": {"one-of": ["boolean", "text"]}}},
            "RowBoundarySource": {"members": {"claim": "text"}}
        }
    }"#;

    const READABLE: &str = "/profile/readableFields/[]";
    const PROJECTION: &str = "/hook/projection/[]";

    fn shape() -> ModelShape {
        serde_json::from_str(SHAPE).unwrap()
    }

    fn sample() -> Value {
        json!({
            "action": {"defaultProfileId": "clerk"},
            "attempts": {"maximumAttempts": 3},
            "field": {"fieldType": {"maximumLength": 9, "minimumLength": 2}, "pattern": "^a"},
            "guard": {"fieldTypes": {"status": {"maximumLength": 9, "minimumLength": 2}}},
            "hook": {"projection": ["name"]},
            "input": {"fieldType": {"maximumLength": 9, "minimumLength": 2}, "pattern": "^b"},
            "policy": {"id": "second-look"},
            "profile": {
                "id": "clerk",
                "principalClaim": "sub",
                "readableFields": ["name"],
                "requiredFilters": [["name"]],
                "requiredScopes": ["records"],
                "rowBoundaries": [{"claim": "office"}]
            },
            "when": {"equals": "open"},
            "write": {"fieldTypes": {"name": {"maximumLength": 9, "minimumLength": 2}}},
            "zone": {"timezone": "Asia/Colombo"}
        })
    }

    /// What a project with `place` set to `listed`, once its requests exercise
    /// all of it, leaves open in a package with `package` there.
    fn open(place: &str, listed: Value, package: Value) -> Vec<String> {
        let mut model = sample();
        *at(&mut model, place) = listed;
        let coverage = all_of(&model, shape());
        *at(&mut model, place) = package;
        coverage.unproven_members(&model)
    }

    fn nothing() -> Vec<String> {
        Vec::new()
    }

    fn coverage(requests: &Value) -> Result<Vec<String>, String> {
        let source = json!({
            "projects": [{"id": "sample", "path": "sample", "requests": requests}]
        });
        covered(
            &Rehearsal::parse(source.to_string().as_bytes())?,
            &shape(),
            |_| Ok(sample()),
        )
        .map(|covered| covered.into_keys().collect())
    }

    fn request(id: &str, outcome: &str, exercises: &[&str]) -> Value {
        json!({
            "id": id,
            "outcome": outcome,
            "send": {"profile": "clerk", "method": "GET", "path": "/v1/x"},
            "exercises": exercises
        })
    }

    /// Whether requests cover `entry` when only allowed ones name it, and when
    /// a refused one does too.
    fn covered_by(entry: &str) -> (bool, bool) {
        let allowed = request("reads", "allowed", &[entry]);
        let refused = request("is-refused", "refused", &[entry]);
        let has = |requests: Value| {
            coverage(&requests)
                .unwrap()
                .iter()
                .any(|covered| covered == entry)
        };
        (has(json!([allowed])), has(json!([allowed, refused])))
    }

    #[test]
    fn one_item_says_nothing_about_several() {
        let place = "/profile/requiredScopes";
        let (one, other) = (json!(["records"]), json!(["files"]));
        let several = json!(["records", "files"]);

        assert_eq!(open(place, one.clone(), other), nothing());
        assert_eq!(
            open(place, one.clone(), several.clone()),
            ["/profile/requiredScopes: several"]
        );
        assert_eq!(open(place, several, one), ["/profile/requiredScopes: one"]);
        assert_eq!(
            open(
                "/profile/rowBoundaries",
                json!([{"claim": "office"}]),
                json!([{"claim": "office"}, {"claim": "district"}])
            ),
            ["/profile/rowBoundaries: several"]
        );
        assert_eq!(
            open(
                "/profile/requiredFilters",
                json!([["name"]]),
                json!([["name", "name"]])
            ),
            ["/profile/requiredFilters/[]: several"]
        );
        assert_eq!(covered_by("/profile/requiredScopes: one"), (false, true));
    }

    #[test]
    fn a_request_must_name_the_default_profile() {
        let entry = "/action/defaultProfileId";

        assert_eq!(covered_by(entry), (false, true));
        assert!(!coverage(&json!([
            request("reads", "allowed", &[]),
            request("is-refused", "refused", &[])
        ]))
        .unwrap()
        .contains(&entry.to_owned()));
    }

    #[test]
    fn a_limit_of_a_value_needs_a_refused_request() {
        assert_eq!(covered_by("/input/fieldType/maximumLength"), (false, true));
        assert_eq!(covered_by("/field/pattern"), (false, true));
    }

    #[test]
    fn a_type_that_a_guard_compares_with_refuses_no_value() {
        let limits =
            ["maximumLength", "minimumLength"].map(|limit| format!("/guard/fieldTypes/*/{limit}"));

        assert_eq!(covered_by(&limits[0]), (true, true));
        coverage(&json!([
            request("reads", "allowed", &[&limits[0], &limits[1]]),
            request("is-refused", "refused", &[&limits[0], &limits[1]])
        ]))
        .unwrap();
    }

    /// The engine checks what a script writes against the length and the codes
    /// of its types, so they stay limits.
    #[test]
    fn a_type_of_a_script_write_stays_a_limit() {
        assert_eq!(
            covered_by("/write/fieldTypes/*/maximumLength"),
            (false, true)
        );
        assert_eq!(
            COMPARED_TYPES,
            [
                ("CompiledCommitGuard", &["fieldTypes"][..]),
                ("CompiledTimerPredicate", &["fieldTypes"][..]),
            ]
        );
    }

    #[test]
    fn a_refused_request_exercises_one_limit() {
        let refusal = |exercises: &[&str]| {
            coverage(&json!([
                request("writes", "allowed", exercises),
                request("is-refused", "refused", exercises)
            ]))
            .err()
        };

        assert_eq!(
            refusal(&["/input/pattern", "/field/pattern"]).unwrap(),
            "project sample: request is-refused is refused by CompiledActionInput.pattern and \
             CompiledField.pattern, and only one limit can refuse it"
        );
        assert_eq!(
            refusal(&["/input/fieldType/maximumLength", "/input/pattern"]).unwrap(),
            "project sample: request is-refused is refused by CompiledActionInput.pattern and \
             FieldTypeSource.maximumLength, and only one limit can refuse it"
        );
        assert_eq!(
            refusal(&[
                "/input/fieldType/maximumLength",
                "/field/fieldType/maximumLength"
            ]),
            None
        );
    }

    #[test]
    fn a_request_in_one_zone_says_nothing_about_another() {
        let open = |listed: Value, package: Value| open("/zone/timezone", listed, package);

        assert_eq!(open(json!("UTC"), json!("UTC")), nothing());
        assert_eq!(
            open(json!("Asia/Colombo"), json!("Europe/Paris")),
            nothing()
        );
        assert_eq!(
            open(json!("UTC"), json!("Asia/Colombo")),
            ["/zone/timezone: (another zone)"]
        );
        assert_eq!(
            open(json!("Asia/Colombo"), json!("UTC")),
            ["/zone/timezone: UTC"]
        );
        assert_eq!(open(json!("UTC"), json!(null)), ["/zone/timezone: null"]);
        assert_eq!(covered_by("/zone/timezone: (another zone)"), (false, true));
    }

    #[test]
    fn one_attempt_says_nothing_about_several() {
        let open =
            |listed: Value, package: Value| open("/attempts/maximumAttempts", listed, package);

        assert_eq!(open(json!(3), json!(5)), nothing());
        assert_eq!(open(json!(3), json!(1)), ["/attempts/maximumAttempts: 1"]);
        assert_eq!(
            open(json!(1), json!(3)),
            ["/attempts/maximumAttempts: (several)"]
        );
    }

    #[test]
    fn an_applied_proposal_does_not_show_what_one_attempt_does() {
        let covered = |attempts: u32| {
            let mut model = sample();
            model["attempts"]["maximumAttempts"] = json!(attempts);
            let source = json!({"projects": [{
                "id": "sample",
                "path": "sample",
                "requests": [request("applies", "allowed", &[])]
            }]});
            let rehearsal = Rehearsal::parse(source.to_string().as_bytes()).unwrap();
            let mut covered = covered(&rehearsal, &shape(), |_| Ok(model.clone())).unwrap();
            covered.retain(|entry, _| entry.starts_with("/attempts/"));
            covered.into_keys().collect::<Vec<_>>()
        };

        assert_eq!(covered(3), ["/attempts/maximumAttempts: (several)"]);
        assert_eq!(covered(1), nothing());
    }

    #[test]
    fn a_claim_that_names_the_caller_counts_by_itself() {
        let open =
            |listed: Value, package: Value| open("/profile/rowBoundaries/0/claim", listed, package);
        let claim = "/profile/rowBoundaries/[]/claim";

        assert_eq!(open(json!("office"), json!("district")), nothing());
        assert_eq!(
            open(json!("office"), json!("sub")),
            [format!("{claim}: (same as principalClaim)")]
        );
        assert_eq!(open(json!("sub"), json!("office")), [claim]);
    }

    #[test]
    fn a_name_that_the_engine_knows_counts_by_itself() {
        for name in [
            "sub",
            "id",
            "items",
            "registry:recipients",
            "registry-recipients",
            "registry-consent-scopes",
            "system-proposal-apply",
            "system-record-timer",
        ] {
            assert_eq!(
                open("/profile/id", json!("clerk"), json!(name)),
                ["/profile/id: (another value)"],
                "{name}"
            );
        }
        assert_eq!(
            open("/profile/id", json!("clerk"), json!("desk")),
            nothing()
        );
    }

    #[test]
    fn an_empty_text_counts_by_itself() {
        assert_eq!(
            open("/when/equals", json!("open"), json!("")),
            ["/when/equals: (empty text)"]
        );
        assert_eq!(
            open("/when/equals", json!(""), json!("open")),
            ["/when/equals: (text)"]
        );
    }

    #[test]
    fn a_policy_of_any_version_is_named() {
        let requests = json!([
            request("reads", "allowed", &["/policy/**: unused"]),
            request("is-refused", "refused", &["/policy/**: unused"])
        ]);

        assert_eq!(
            coverage(&requests).unwrap_err().lines().next().unwrap(),
            "project sample: request reads exercises /policy/**: unused, which stands for \
             nothing that the project uses"
        );
        assert_eq!(covered_by("/policy/version: absent"), (false, true));
    }

    /// An allowed request that lacks something, beside one that shows it.
    fn withholds(edit: impl FnOnce(&mut Value)) -> Result<Vec<String>, String> {
        let mut request = request("reads", "allowed", &[]);
        request["withholds"] = json!([
            {"missing": "note", "shownBy": "reads-all", "entries": [READABLE]},
            {"missing": "note", "shownBy": "reads-all", "in": "event", "entries": [PROJECTION]}
        ]);
        edit(&mut request);
        coverage(&json!([
            self::request("reads-all", "allowed", &[]),
            request
        ]))
    }

    #[test]
    fn a_filter_needs_an_answer_or_event_that_lacks_something() {
        let filters = |covered: Vec<String>| {
            covered
                .into_iter()
                .filter(|entry| [READABLE, PROJECTION].contains(&entry.as_str()))
                .collect::<Vec<_>>()
        };

        assert_eq!(filters(withholds(|_| {}).unwrap()), [PROJECTION, READABLE]);
        assert_eq!(
            filters(withholds(|request| request["withholds"] = json!([])).unwrap()),
            nothing()
        );
        for outcome in ["allowed", "refused"] {
            assert_eq!(
                coverage(&json!([request("reads", outcome, &[READABLE])])).unwrap_err(),
                format!(
                    "project sample: request reads exercises {READABLE}, which refuses nothing \
                     and belongs into `withholds`"
                )
            );
        }
    }

    #[test]
    fn a_request_withholds_only_what_another_one_shows() {
        for (edit, reason) in [
            (
                (|request| request["withholds"][0]["shownBy"] = json!("reads")) as fn(&mut Value),
                "withholds what reads shows, which is no other allowed request".to_owned(),
            ),
            (
                |request| request["withholds"][0]["in"] = json!("event"),
                format!("withholds {READABLE}, which filters an answer and not an event"),
            ),
            (
                |request| request["withholds"][1]["in"] = json!("answer"),
                format!("withholds {PROJECTION}, which filters an event and needs `in: event`"),
            ),
            (
                |request| request["withholds"][0]["entries"] = json!(["/field/pattern"]),
                "withholds /field/pattern, which filters nothing and belongs into `exercises`"
                    .to_owned(),
            ),
            (
                |request| request["withholds"][0]["entries"] = json!(["/recipients"]),
                "withholds /recipients, which stands for nothing that the project uses".to_owned(),
            ),
        ] {
            assert_eq!(
                withholds(edit).unwrap_err(),
                format!("project sample: request reads {reason}")
            );
        }
        assert!(withholds(|request| request["outcome"] = json!("refused"))
            .unwrap_err()
            .contains("request reads is refused and withholds something"));
    }
}

/// Every project under `products/`, as a path from the repository root.
fn repository_projects() -> Vec<String> {
    fn find(directory: &Path, into: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() && !path.ends_with("node_modules") {
                find(&path, into);
            } else if path.ends_with("registry.yaml") {
                into.push(directory.to_owned());
            }
        }
    }
    let repository = repository();
    let mut found = Vec::new();
    find(&repository.join("products"), &mut found);
    assert!(found.len() > 50, "the projects moved");
    found.sort();
    found
        .iter()
        .map(|path| {
            path.strip_prefix(&repository)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}
