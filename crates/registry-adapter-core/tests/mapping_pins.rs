// SPDX-License-Identifier: Apache-2.0

use registry_adapter_core::ProjectScript;
use serde_json::json;

#[test]
fn an_explicit_model_pin_is_part_of_the_reviewed_project() {
    let digest = format!("sha256:{}", "1".repeat(64));
    let legacy = json!({"id":"script","file":"x.rhai","digest":digest});
    let script: ProjectScript = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(serde_json::to_value(script).unwrap(), legacy);
    let mut bound = legacy;
    bound["mapping"] = json!({"file":"x.mapping.yaml","digest":digest});
    let script: ProjectScript = serde_json::from_value(bound.clone()).unwrap();
    assert_eq!(serde_json::to_value(script).unwrap(), bound);
    bound["mapping"].as_object_mut().unwrap().remove("digest");
    assert!(serde_json::from_value::<ProjectScript>(bound).is_err());
}
