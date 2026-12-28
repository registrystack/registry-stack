// SPDX-License-Identifier: Apache-2.0
//! The approved HTTP signature and the operator's independent manual grant
//! must agree before a project can bind the operation.
use registry_flow::Error;
use registry_flow_host::installation::Installation;
use registry_platform_config::{service_roles::decode_service_roles, sha256_uri};
use serde_json::{json, Value};

const WRITE: &[u8] = include_bytes!(
    "../../../products/flow/integration/http_requests/submit/contracts/providers/http.public.json"
);
const READ: &[u8] = include_bytes!(
    "../../../products/flow/integration/http_requests/search/contracts/providers/http.public.json"
);

fn site(export: &[u8], name: &str) -> Value {
    let write = name == "submit";
    let policy = json!({"enabled":true,"authentication":"none","destination":"unrestricted",
        "network":"private","transport":"private-network-plaintext","allowedPrivateCidrs":["10.20.30.40/32"],
        "effect":if write {"write"} else {"read"}, "recipient":"depot",
        "purpose":if write {"dispatch"} else {"directory"},
        "methods":if write {json!(["SUBMIT","PATCH"])} else {json!(["SEARCH"])},
        "connectTimeoutMilliseconds":500,"attemptTimeoutMilliseconds":2000,"maximumRequestBytes":1024,
        "maximumResponseBytes":256,"maximumRequestsPerMinute":60});
    json!({"capabilityVersion":2,"secretProviders":{"environment":{}},"hooks":{},
        "providers":{"web":{"provider":"http.public","contractRef":"secret:env/HTTP_EXPORT",
            "expectedDigest":sha256_uri(export),"audience":"depot","operations":{"request":{
                "role":"http-worker","profile":"direct","attemptTimeoutMilliseconds":2000,
                "variants":[{"settings":{"request":name,"version":"1"},"directHttp":policy}]}}}}})
}

fn grant(site: &mut Value) -> &mut Value {
    &mut site["providers"]["web"]["operations"]["request"]
}

fn binding(site: &Value, bytes: &[u8]) -> registry_flow::Result<registry_flow::Binding> {
    serde_json::from_value::<Installation>(site.clone())
        .unwrap()
        .binding("web.request", bytes)
}

#[test]
fn an_unguarded_write_needs_both_approvals_without_changing_dispatch_authority() {
    let mut install = site(WRITE, "submit");
    assert!(matches!(binding(&install, WRITE), Err(Error::Incompatible)));
    grant(&mut install)["reconciliationRole"] = json!("flow-operator");
    let approved = binding(&install, WRITE).unwrap();
    assert_eq!(approved.role, "http-worker");
    assert_eq!(approved.maximum_attempts, 1);
    assert!(!approved.business_uniqueness);

    // Re-pin the changed export so a digest mismatch cannot explain rejection.
    let mut changed: Value = serde_json::from_slice(WRITE).unwrap();
    changed["operations"]["request"][0]["recovery"]
        .as_object_mut()
        .unwrap()
        .remove("settlement");
    let changed = serde_json::to_vec(&changed).unwrap();
    let mut unsigned = site(&changed, "submit");
    for supplied in [false, true] {
        if supplied {
            grant(&mut unsigned)["reconciliationRole"] = json!("flow-operator");
        }
        assert!(matches!(
            binding(&unsigned, &changed),
            Err(Error::Incompatible)
        ));
    }
    for invalid in [json!(null), json!(""), json!("flow:reconcile")] {
        grant(&mut install)["reconciliationRole"] = invalid;
        assert!(serde_json::from_value::<Installation>(install.clone()).is_err());
    }
}

#[test]
fn read_and_owner_settlement_do_not_accept_a_manual_role() {
    let mut read = site(READ, "search");
    binding(&read, READ).unwrap();
    grant(&mut read)["reconciliationRole"] = json!("flow-operator");
    assert!(matches!(binding(&read, READ), Err(Error::Incompatible)));
    let mut guarded = site(WRITE, "submit");
    grant(&mut guarded)["reconciliationRole"] = json!("flow-operator");
    grant(&mut guarded)["variants"][0]["directHttp"]["protocol"] = json!({
        "lookupPath":"/requests/{operationKey}","settlementPath":"/requests/{operationKey}/settle",
        "committedStatus":201,"idPointer":"/id","retired":{"pointer":"/code","equals":"key_retired"}});
    assert!(matches!(binding(&guarded, WRITE), Err(Error::Incompatible)));
}

#[test]
fn catalogue_resolves_the_officer_separately_from_the_worker() {
    let roles = decode_service_roles(
        "service.yaml",
        br#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  http-worker: {actorKind: service, accessProfiles: {http: [direct]}}
  flow-operator: {actorKind: service, accessProfiles: {flow: [inspect]}}
"#,
    )
    .unwrap();
    let mut install = site(WRITE, "submit");
    let catalogue = |site: &Value| {
        serde_json::from_value::<Installation>(site.clone())
            .unwrap()
            .catalogue(&roles, |_| Ok(WRITE.to_vec()))
    };
    for ineligible in ["unassigned", "http-worker"] {
        grant(&mut install)["reconciliationRole"] = json!(ineligible);
        assert!(matches!(catalogue(&install), Err(Error::Incompatible)));
    }
    grant(&mut install)["reconciliationRole"] = json!("flow-operator");
    let result = catalogue(&install).unwrap();
    assert_eq!(
        result["providers"]["web"]["operations"]["request"]["role"],
        "http-worker"
    );
}

#[cfg(feature = "schema")]
#[test]
fn only_the_v2_installation_schema_selects_an_officer() {
    use registry_flow_host::installation::{schema, schema_v2};
    let old: Value = serde_json::from_slice(&schema().unwrap()).unwrap();
    let new: Value = serde_json::from_slice(&schema_v2().unwrap()).unwrap();
    let pointer = "/$defs/Grant/properties/reconciliationRole";
    assert!(old.pointer(pointer).is_none());
    assert_eq!(
        new.pointer(pointer),
        Some(&json!({"$ref":"#/$defs/LocalId"}))
    );
}
