// SPDX-License-Identifier: Apache-2.0

use registry_platform_config::identity_facts;
use registry_platform_config::public_function_access::{
    check_breg_profiles, scheduling_availability_scope, BregPublicListMode,
    CheckedBregPublicAccess, PublicAuthorityError as Error,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const CLIENT: &str = "portal-functions-reader";

fn breg() -> Value {
    // The pinned owner example includes real Action and Proposal authorities,
    // alongside the Record-only `facility-reader` role.
    let mut report: Value = serde_json::from_str(include_str!(
        "../../../products/breg/examples/formats/explain/access-explanation.json"
    ))
    .unwrap();
    for record in report["recordTypes"].as_array_mut().unwrap() {
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" {
                profile.as_object_mut().unwrap().remove("readPaths");
            }
        }
    }
    report
}

fn check(explanation: &Value) -> Result<CheckedBregPublicAccess, Error> {
    check_breg_profiles(explanation, &["facility-reader".into()], CLIENT)
}

#[test]
fn uses_current_record_profiles_and_their_exact_scope_union() {
    let report = breg();
    let checked = check(&report).unwrap();
    assert_eq!(
        checked.scopes,
        BTreeSet::from(["registry:facility:read".into()])
    );
    assert!(checked.has_browse_list());
    assert!(checked
        .lists
        .iter()
        .all(|list| list.profile.as_str() == "facility-reader"
            && list.mode == BregPublicListMode::Browse));
    assert!(matches!(
        check_breg_profiles(&report, &["typo".into()], CLIENT),
        Err(Error::UnknownBregProfile(_))
    ));

    for member in [
        "actions",
        "statisticalDatasets",
        "externalViews",
        "refreshExternalProjections",
        "routes",
        "claimContractError",
    ] {
        let mut malformed = report.clone();
        malformed.as_object_mut().unwrap().remove(member);
        assert_eq!(check(&malformed), Err(Error::BregReport));
    }
    let mut old = report;
    old["apiVersion"] = json!("id.registrystack.org/formats/breg/access-explanation/v1");
    assert_eq!(check(&old), Err(Error::BregReport));

    let mut malformed = breg();
    malformed["actions"]["actions"][0]["execution"]["mode"] = json!("immediate");
    assert_eq!(check(&malformed), Err(Error::BregReport));
}

#[test]
fn selected_and_alternate_profiles_cannot_reach_external_authority() {
    let report = breg();
    for (field, authority) in [
        ("externalViews", "external View access"),
        ("refreshExternalProjections", "external projection refresh"),
    ] {
        let mut selected = report.clone();
        selected[field] = json!([{"profileId":"facility-reader","resources":["directory"]}]);
        assert_eq!(
            check(&selected).unwrap_err().to_string(),
            format!("BReg profile facility-reader permits {authority}")
        );

        let mut alternate = report.clone();
        alternate["recordTypes"][0]["profiles"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "alternate-reader",
                "actorKind": "service",
                "requesterClients": [CLIENT],
                "requiredScopes": ["registry:facility:read"],
                "operations": ["get", "list"],
                "allowCount": false,
                "allowDataExport": false,
                "revisionAccess": false
            }));
        alternate[field] = json!([{"profileId":"alternate-reader","resources":["directory"]}]);
        assert_eq!(
            check(&alternate).unwrap_err().to_string(),
            format!("BReg profile alternate-reader permits {authority}")
        );
        alternate["recordTypes"][0]["profiles"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["requesterClients"] = json!(["other-client"]);
        // Sharing the only public scope is still refused even when the client differs;
        // once alternate-reader requires its own scope, the external grant no longer blocks.
        assert!(matches!(check(&alternate), Err(Error::BregScope { .. })));
        alternate["recordTypes"][0]["profiles"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["requiredScopes"] = json!(["registry:other:read"]);
        assert!(check(&alternate).is_ok());

        alternate[field][0]["profileId"] = json!("unknown-profile");
        assert_eq!(check(&alternate), Err(Error::BregReport));
    }
}

#[test]
fn refuses_record_caps_and_other_surfaces_reached_by_the_same_token() {
    let record = |value: &mut Value| {
        value["recordTypes"]
            .as_array()
            .unwrap()
            .iter()
            .position(|record| {
                record["profiles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["id"] == "facility-reader")
            })
            .unwrap()
    };
    let report = breg();
    for (field, value) in [
        ("operations", json!(["get", "list", "create"])),
        ("allowCount", json!(true)),
        ("allowDataExport", json!(true)),
        ("revisionAccess", json!(true)),
        ("readableAttachments", json!(["external-document"])),
        ("readPaths", json!([{}])),
    ] {
        let mut wider = report.clone();
        let index = record(&mut wider);
        wider["recordTypes"][index]["profiles"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["id"] == "facility-reader")
            .unwrap()[field] = value;
        assert!(
            matches!(check(&wider), Err(Error::BregRecordCeiling(_))),
            "{field}"
        );
    }

    let mut wider = report.clone();
    wider["recordTypes"][0]["profiles"][0]["requiredScopes"] = json!(["registry:facility:read"]);
    assert!(matches!(check(&wider), Err(Error::BregAlternateProfile(_))));
    wider["recordTypes"][0]["profiles"][0]["requesterClients"] = json!(["different-client"]);
    assert!(matches!(check(&wider), Err(Error::BregScope { .. })));
    wider["recordTypes"][0]["profiles"][0]["requiredScopes"] = json!(["registry:directory:write"]);
    assert!(check(&wider).is_ok());

    let mut wider = report.clone();
    wider["actions"]["actions"][0]["permissions"][0]["requiredScopes"] =
        json!(["registry:facility:read"]);
    assert!(matches!(check(&wider), Err(Error::BregAction(_))));

    let mut wider = report.clone();
    wider["actions"]["actions"][1]["execution"]["proposal"]["permissions"][0]["profileId"] =
        json!("facility-reader");
    assert!(matches!(check(&wider), Err(Error::BregProposal(_))));

    let mut wider = report;
    wider["statisticalDatasets"] = json!([{"accessProfiles": [{
        "id": "statistics", "requiredScopes": ["registry:facility:read"]
    }], "readLive": ["statistics"], "readExact": [], "publish": [], "readReleases": [] }]);
    assert!(matches!(check(&wider), Err(Error::BregStatistics(_))));
}

#[test]
fn public_breg_profiles_require_a_dedicated_scope_not_held_by_non_selected_profiles() {
    // A scope-less profile is refused even when restricted to the dedicated client.
    let mut report = breg();
    for record in report["recordTypes"].as_array_mut().unwrap() {
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" {
                profile["requiredScopes"] = json!([]);
                profile["actorKind"] = json!("service");
                profile["requesterClients"] = json!([CLIENT]);
            }
        }
    }
    assert!(matches!(check(&report), Err(Error::BregScope { .. })));
    assert!(matches!(
        check_breg_profiles(&report, &["facility-reader".into()], "staff"),
        Err(Error::BregClient(_))
    ));

    // A scope-less non-selected profile admitting the dedicated client is still
    // refused as BregAlternateProfile before the dedicated-scope check runs.
    let mut scopeless_alternate = breg();
    scopeless_alternate["recordTypes"][0]["profiles"][0]["requiredScopes"] = json!([]);
    scopeless_alternate["recordTypes"][0]["profiles"][0]["requesterClients"] = json!([CLIENT]);
    assert!(matches!(
        check(&scopeless_alternate),
        Err(Error::BregAlternateProfile(_))
    ));
    scopeless_alternate["recordTypes"][0]["profiles"][0]["requesterClients"] = json!(["staff"]);
    assert!(check(&scopeless_alternate).is_ok());

    // A profile whose only scope is also required by a non-selected staff profile is refused,
    // while still returning every reached list grant for single-run browse checks.
    let mut shared = breg();
    shared["recordTypes"][0]["profiles"][0]["requesterClients"] = json!(["staff"]);
    shared["recordTypes"][0]["profiles"][0]["requiredScopes"] = json!(["registry:facility:read"]);
    let err = check(&shared).unwrap_err();
    assert_eq!(
        err.to_string(),
        "BReg profile facility-reader requires no scope that no other profile in the project requires"
    );
    match err {
        Error::BregScope { profiles, lists } => {
            assert_eq!(profiles.len(), 1);
            assert_eq!(profiles[0].as_str(), "facility-reader");
            assert!(!lists.is_empty());
        }
        other => panic!("expected BregScope, got {other:?}"),
    }

    // Multiple selected profiles failing the dedicated-scope rule are all reported together.
    let mut two_bad = breg();
    two_bad["recordTypes"][0]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "second-public",
            "actorKind": "service",
            "requesterClients": [CLIENT],
            "requiredScopes": [],
            "operations": ["list"],
            "allowCount": false,
            "allowDataExport": false,
            "revisionAccess": false
        }));
    for record in two_bad["recordTypes"].as_array_mut().unwrap() {
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" {
                profile["requiredScopes"] = json!([]);
                profile["actorKind"] = json!("service");
                profile["requesterClients"] = json!([CLIENT]);
            }
        }
    }
    match check_breg_profiles(
        &two_bad,
        &["facility-reader".into(), "second-public".into()],
        CLIENT,
    ) {
        Err(Error::BregScope { profiles, lists }) => {
            let names: Vec<&str> = profiles.iter().map(|id| id.as_str()).collect();
            assert_eq!(names, vec!["facility-reader", "second-public"]);
            assert!(lists
                .iter()
                .any(|list| list.profile.as_str() == "second-public"));
        }
        other => panic!("expected BregScope with both profiles, got {other:?}"),
    }

    // Adding a second scope only the public profile requires satisfies the rule.
    for record in shared["recordTypes"].as_array_mut().unwrap() {
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" {
                profile["requiredScopes"] =
                    json!(["registry:facility:read", "registry:facility:public"]);
            }
        }
    }
    let checked = check(&shared).unwrap();
    assert_eq!(
        checked.scopes,
        BTreeSet::from([
            "registry:facility:read".into(),
            "registry:facility:public".into(),
        ])
    );
}

#[test]
fn public_breg_lists_distinguish_search_and_browse_grants_and_parse_minimum_length() {
    let mut report = breg();
    for record in report["recordTypes"].as_array_mut().unwrap() {
        let record_type = record["recordType"].as_str().unwrap().to_owned();
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" && record_type == "facility" {
                profile["requiredFilters"] = json!([
                    {"fields": ["facility-code"], "minimumLength": 4},
                    {"fields": ["city", "status"]}
                ]);
            }
        }
    }
    let checked = check(&report).unwrap();
    let facility = checked
        .lists
        .iter()
        .find(|list| list.record_type.as_str() == "facility")
        .expect("facility list");
    assert_eq!(facility.mode, BregPublicListMode::Search);
    assert_eq!(facility.required_filters.len(), 2);
    assert_eq!(facility.required_filters[0].minimum_length, Some(4));
    assert_eq!(facility.required_filters[1].minimum_length, None);
    let operator = checked
        .lists
        .iter()
        .find(|list| list.record_type.as_str() == "operator")
        .expect("operator list");
    assert_eq!(operator.mode, BregPublicListMode::Browse);
    assert!(operator.required_filters.is_empty());

    // Malformed requiredFilters in the explanation are refused as BregReport.
    for invalid in [
        json!([{"fields": []}]),
        json!([{"fields": ["facility-code"], "minimumLength": 0}]),
        json!([{"fields": ["facility-code"], "minimumLength": 1025}]),
        json!([{"fields": ["facility-code", "facility-code"]}]),
    ] {
        let mut malformed = report.clone();
        for record in malformed["recordTypes"].as_array_mut().unwrap() {
            for profile in record["profiles"].as_array_mut().unwrap() {
                if profile["id"] == "facility-reader" {
                    profile["requiredFilters"] = invalid.clone();
                }
            }
        }
        assert_eq!(check(&malformed), Err(Error::BregReport), "{invalid}");
    }
}

#[test]
fn scheduling_requires_one_profile_and_one_scope_not_reused_by_another_profile() {
    let input = b"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: scheduling
issuer: https://identity.example.test
audience: urn:scheduling:public
allowedClients: [portal-functions-reader]
accessProfiles:
  - id: availability
    scopes: [calendar:availability]
  - id: reads
    scopes: [calendar:read]
";
    let mut facts = identity_facts::read("scheduling-facts.yaml", input).unwrap();
    let availability = ["availability".into()];
    assert_eq!(
        scheduling_availability_scope(&facts, &availability, CLIENT),
        Ok("calendar:availability")
    );
    assert_eq!(
        scheduling_availability_scope(&facts, &["availability".into(), "reads".into()], CLIENT),
        Err(Error::SchedulingProfile)
    );
    assert_eq!(
        scheduling_availability_scope(&facts, &availability, "different-client"),
        Err(Error::SchedulingClient)
    );
    facts.access_profiles[1].scopes = vec!["calendar:availability".into()];
    assert_eq!(
        scheduling_availability_scope(&facts, &availability, CLIENT),
        Err(Error::SchedulingScope)
    );
    facts.access_profiles[0].scopes.push("calendar:read".into());
    assert_eq!(
        scheduling_availability_scope(&facts, &availability, CLIENT),
        Err(Error::SchedulingScope)
    );
}
