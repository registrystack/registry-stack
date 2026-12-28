// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources};

#[test]
fn returned_fields_keep_the_source_of_an_invalid_member() {
    let supplier = load("../../products/flow/examples/classification").unwrap();
    for (name, value) in [("maximumLength", "0"), ("unexpected", "true")] {
        let mut files = supplier.sources().clone();
        let text = std::str::from_utf8(&files["flow.yaml"]).unwrap();
        let amended = text.replace(
            "from: start.finding",
            &format!("from: start.finding, {name}: {value}"),
        );
        let line = amended
            .lines()
            .position(|line| line.contains(name))
            .unwrap()
            + 1;
        files.insert("flow.yaml".into(), amended.into_bytes());
        let errors = load_sources(files).unwrap_err();
        assert!(
            errors.iter().any(|d| d.path
                == format!(
                    "/processes/classify/callable/returns/pass/fields/acceptedFinding/{name}"
                )
                && d.source.as_ref().and_then(|s| s.line) == Some(line)
                && d.source
                    .as_ref()
                    .and_then(|s| s.column)
                    .is_some_and(|c| c > 65)),
            "{errors:?}"
        );
    }
}
