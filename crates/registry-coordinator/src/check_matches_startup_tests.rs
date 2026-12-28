//! `coordinatorctl check --runtime-config` with the project and
//! the start of `coordinator` refuse the same runtime documents.

use std::path::Path;

use registry_platform_testing::{
    assert_check_matches_startup, example_document, refusals, write_document, Expressions, Refusals,
};
use serde_json::{json, Value};

use crate::definition::Definition;
use crate::deployment;
use crate::project_check::check_runtime;
use crate::runtime::DEFAULT_POSTURE;
use crate::service::StartupInputs;

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/coordinator");
    let examples = products.join("examples");
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");
    let mut valid = example_document(&examples.join("single-flow-runtime.yaml"));
    let mut definitions = Vec::new();
    for (workflow, entry) in valid["deployment"]["workflows"]
        .as_object_mut()
        .expect("the example's workflows")
    {
        let project = examples.join(workflow);
        let package = root.join(workflow);
        let digest = deployment::package(&project, &package).expect("the example package");
        entry["package"] = json!({"root": package, "expectedDigest": digest});
        definitions.push(Definition::load(&project).expect("the example project"));
    }
    let schema = example_document(&products.join("generated/runtime/runtime.schema.json"));

    let write = |document: &Value| write_document(&root, document);
    let startup = |document: &Value| {
        let path = write(document);
        let Err(error) = StartupInputs::load(&path, DEFAULT_POSTURE) else {
            return Refusals::new();
        };
        let mut refused = refusals(error.report().diagnostics());
        // The check also reads a file without a deployment, for local
        // authoring, and does not look for the packages on the host.
        refused.remove("coordinator.deployment.refused");
        // One rule, with the code of a command at startup.
        if refused.remove("coordinator.command.workflow-binding") {
            refused.insert("coordinator.runtime.workflow-binding".to_owned());
        }
        refused
    };
    let check = |document: &Value, expressions| {
        let path = write(document);
        let filled = expressions == Expressions::Filled;
        definitions
            .iter()
            .flat_map(|definition| {
                let checked =
                    check_runtime(&path, Some(definition), filled, DEFAULT_POSTURE, false);
                refusals(checked.findings.diagnostics())
            })
            .collect::<Refusals>()
    };
    assert_check_matches_startup(&valid, &schema, startup, check);

    // The names of `triggers` belong to the workflow, so no change to the file
    // alone makes them.
    for workflow in ["delayed-follow-up", "not-deployed"] {
        let mut unbound = valid.clone();
        unbound["eventSources"] = json!({"district": {
            "source": "urn:example:district",
            "triggers": {workflow: {"submitted": {"hmacSha256KeyRef": "secret:file/district"}}},
        }});
        let refused = Refusals::from(["coordinator.event.configuration".to_owned()]);
        assert_eq!(startup(&unbound), refused, "{workflow}");
        assert_eq!(check(&unbound, Expressions::Filled), refused, "{workflow}");
    }
}
