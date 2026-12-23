// SPDX-License-Identifier: Apache-2.0
//! An owner writes a question for an installed office. The installation says
//! which offices answer questions, under which policy, and what they may see.
use super::{officer_decision::read_yaml, run, words};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{fs, path::Path};

pub(super) fn installation() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/event-permission");
    fs::create_dir_all(dir.path().join("packs/events")).unwrap();
    for name in [
        "dependencies.yaml",
        "packs/events/pack.yaml",
        "packs/events/service.yaml",
    ] {
        fs::copy(source.join(name), dir.path().join(name)).unwrap();
    }
    dir
}

/// Install a changed service under its own verified pins.
pub(super) fn vary(root: &Path, edit: impl FnOnce(&mut Value)) {
    let dir = root.join("packs/events");
    let mut service = read_yaml(&dir.join("service.yaml"));
    edit(&mut service);
    let service = service.to_string();
    let mut pack = read_yaml(&dir.join("pack.yaml"));
    pack["members"]["service.yaml"] = json!(sha256_uri(service.as_bytes()));
    let pack = pack.to_string();
    fs::write(dir.join("service.yaml"), service).unwrap();
    fs::write(dir.join("pack.yaml"), &pack).unwrap();
    prepare(root, |all| {
        all["releases"]["events"]["digest"] = json!(sha256_uri(pack.as_bytes()));
    });
}

/// Change what the person who runs the installation wrote.
pub(super) fn prepare(root: &Path, edit: impl FnOnce(&mut Value)) {
    let path = root.join("dependencies.yaml");
    let mut dependencies = read_yaml(&path);
    edit(&mut dependencies);
    fs::write(path, dependencies.to_string()).unwrap();
}

#[test]
fn the_report_says_what_each_office_may_see_and_be_asked() {
    let dir = installation();
    let report = run(dir.path(), "author", &["--draft"], true);
    let offices = report["offices"].as_array().unwrap();
    let office = |id: &str| offices.iter().find(|office| office["id"] == id).unwrap();
    let places = office("public-places");
    assert_eq!(
        places["questions"],
        json!({"policy":"public-places-questions","outcomes":["done","could-not-do"]})
    );
    assert_eq!(
        places["facts"][1],
        json!({"id":"event-place","label":"Place",
            "from":{"pack":"events","type":"event-application","field":"place"}})
    );
    assert_eq!(
        office("fire-safety")["facts"][3],
        json!({"id":"place-reason","label":"Reason about the place",
            "resultOf":{"office":"public-places","part":"reason"}})
    );
    // An office without questions reads as before.
    assert_eq!(
        office("permits"),
        &json!({"id":"permits","label":"Permits office"})
    );
}

#[test]
fn a_wrong_office_entry_is_refused_where_it_is_written() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &str)] = &[
        (
            "/workLists/public-places/questions",
            |office| {
                office.as_object_mut().unwrap().remove("connection");
            },
            "no connection",
        ),
        (
            "/workLists/public-places/questions/outcomes",
            |office| office["questions"]["outcomes"] = json!(["done"]),
            "general answer policy",
        ),
        (
            "/workLists/public-places/questions/policy",
            |office| office["questions"]["policy"] = json!("event-decision"),
            "not an approval",
        ),
        (
            "/workLists/public-places/facts/1/id",
            |office| office["facts"][1]["id"] = json!("instructions"),
            "reserved",
        ),
        (
            "/workLists/public-places/facts/1/label",
            |office| office["facts"][1]["label"] = json!("Place\nand time"),
            "label",
        ),
        (
            "/workLists/public-places/facts/1/from/pack",
            |office| office["facts"][1]["from"]["pack"] = json!("parks"),
            "No installed service has the alias parks",
        ),
        (
            "/workLists/public-places/facts/1/from/type",
            |office| office["facts"][1]["from"]["type"] = json!("park"),
            "declares no type park",
        ),
        (
            "/workLists/public-places/facts/1/from/field",
            |office| office["facts"][1]["from"]["field"] = json!("caretaker"),
            "no required text field caretaker",
        ),
        (
            "/workLists/public-places/facts/1",
            |office| {
                office["facts"][1]["resultOf"] = json!({"office":"fire-safety","part":"answer"});
            },
            "exactly one source",
        ),
        (
            "/workLists/public-places/facts/1/resultOf/office",
            |office| {
                office["facts"][1] = json!({"id":"decision","label":"Decision",
                    "resultOf":{"office":"permits","part":"answer"}});
            },
            "answers no questions",
        ),
    ];
    for (path, edit, says) in cases {
        let dir = installation();
        prepare(dir.path(), |all| {
            edit(&mut all["workLists"]["public-places"]);
        });
        let report = run(dir.path(), "author", &["--draft"], false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], *path, "{report}");
        let file = finding["source"]["file"].as_str().unwrap();
        assert!(file.ends_with("dependencies.yaml"), "{report}");
        assert!(words(finding).contains(says), "{report}");
    }
}

#[test]
fn an_office_never_passes_on_a_private_reason() {
    let dir = installation();
    prepare(dir.path(), |all| {
        all["workLists"]["fire-safety"]["facts"][3]["resultOf"]["part"] = json!("private-reason");
    });
    let report = run(dir.path(), "author", &["--draft"], false);
    assert_eq!(
        report["diagnostics"][0]["path"], "/workLists/fire-safety/facts/3/resultOf/part",
        "{report}"
    );
}

#[test]
fn two_offices_need_their_own_policies_and_facts_their_own_names() {
    let dir = installation();
    prepare(dir.path(), |all| {
        all["workLists"]["fire-safety"]["questions"]["policy"] = json!("public-places-questions");
    });
    let report = run(dir.path(), "author", &["--draft"], false);
    assert!(
        words(&report["diagnostics"][0]).contains("same policy"),
        "{report}"
    );

    let dir = installation();
    prepare(dir.path(), |all| {
        all["workLists"]["public-places"]["facts"][1]["id"] = json!("event_date");
    });
    let report = run(dir.path(), "author", &["--draft"], false);
    assert_eq!(
        report["diagnostics"][0]["code"], "coordinator.dependencies.fact-id-collision",
        "{report}"
    );
}

#[test]
fn a_start_names_the_record_and_the_version_it_is_about() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &str)] = &[
        (
            "/starts/submitted/subject/version",
            |subject| {
                subject.as_object_mut().unwrap().remove("version");
            },
            "needs version",
        ),
        (
            "/starts/submitted/subject/reference",
            |subject| subject["reference"] = json!("caretaker"),
            "no required text field caretaker",
        ),
        (
            "/starts/submitted/subject/source",
            |subject| subject["source"] = json!("s".repeat(200)),
            "",
        ),
    ];
    for (path, edit, says) in cases {
        let dir = installation();
        vary(dir.path(), |service| {
            edit(&mut service["starts"]["submitted"]["subject"]);
        });
        let report = run(dir.path(), "author", &["--draft"], false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], *path, "{report}");
        assert!(words(finding).contains(says), "{report}");
    }
}
