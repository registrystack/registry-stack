// SPDX-License-Identifier: Apache-2.0
use super::{assigned, examples, installation, plan, promote, run, save};
use serde_json::Value;
use std::{collections::BTreeMap, fs};

#[test]
fn checked_fixtures_restore_each_prediction_and_refuse_noncanonical_changes() {
    let source = installation();
    save(source.path(), &plan(source.path(), &assigned(), true));
    let mut predictions = examples();
    for read in predictions[2]["reads"].as_array_mut().unwrap() {
        read["echo"] = read["query"].clone();
    }
    let promoted = promote(source.path(), &predictions, true);
    let clean = installation();
    let root = clean.path();
    fs::create_dir(root.join("fixtures")).unwrap();
    for (name, text) in promoted["files"].as_object().unwrap() {
        fs::write(root.join(name), text.as_str().unwrap()).unwrap();
    }

    let reopened = run(root, "author", &["--draft"], true);
    let actual = reopened["choices"]["examples"].as_array().unwrap();
    let mut expected = examples();
    for case in &mut expected {
        for read in case["reads"].as_array_mut().unwrap() {
            if read["pending"] == 0 {
                read.as_object_mut().unwrap().remove("pending");
            }
        }
    }
    let by_id = |cases: &[Value]| {
        cases
            .iter()
            .map(|case| (case["id"].as_str().unwrap().to_owned(), case.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(actual.len(), expected.len());
    assert_eq!(by_id(actual), by_id(&expected));

    let file = root.join("fixtures/conditional.yaml");
    let original = fs::read_to_string(&file).unwrap();
    for changed in [
        format!("{original}# private-note\n"),
        original.replacen("S7", "private-stop", 1),
    ] {
        assert_ne!(changed, original);
        fs::write(&file, &changed).unwrap();
        let rejected = run(root, "author", &["--draft"], false);
        assert!(rejected.get("files").is_none());
        for value in ["private-note", "private-stop", "application-21", "R11"] {
            assert!(!rejected.to_string().contains(value));
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), changed);
    }
}
