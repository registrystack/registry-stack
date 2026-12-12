use serde_json::{json, Value};

/// Give a second governed source its own reachable requirement and grant
/// while keeping the first source's pack, connection and extract profiles.
pub fn add_shared_source(bundle: &mut Value, authority: &str) {
    let mut requirement = bundle["requirements"][0].clone();
    let source = requirement["acquisition"]["source"].as_str().unwrap();
    bundle["sources"]["shared-source"] = bundle["sources"][source].clone();
    requirement["acquisition"]["source"] = json!("shared-source");
    requirement["handle"] = json!("shared-lookup");
    requirement["uri"] = json!("urn:example:requirement:shared-lookup:v1");
    requirement["evidenceType"] = json!("urn:example:evidence-type:shared-lookup:v1");
    requirement["concepts"][0]["uri"] = json!("urn:example:concept:shared-lookup");
    requirement["disclosureGuard"]["families"] = json!(["urn:example:family:shared-lookup"]);
    let grants = bundle["authorityProfiles"][authority]["grants"]
        .as_array_mut()
        .unwrap();
    let mut grant = grants[0].clone();
    grant["requirement"] = requirement["uri"].clone();
    grants.push(grant);
    bundle["requirements"]
        .as_array_mut()
        .unwrap()
        .push(requirement);
}
