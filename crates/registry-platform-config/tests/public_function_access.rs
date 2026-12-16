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
        "mandateChecks",
        "routes",
        "claimContractError",
    ] {
        let mut malformed = report.clone();
        malformed.as_object_mut().unwrap().remove(member);
        assert_eq!(check(&malformed), Err(Error::BregReport), "{member}");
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
fn mandate_checks_follow_the_public_ceiling_and_scope_exclusivity() {
    let report = breg();
    let mandate_check = |profile_id: &str, clients: Value, scopes: Value| {
        json!({
            "profileId": profile_id,
            "resources": ["guardianship"],
            "actorKind": "service",
            "requesterClients": clients,
            "principalClaim": "sub",
            "requiredScopes": scopes,
            "requiredPurposes": ["delivery"]
        })
    };

    // Selected profile with mandateChecks is refused.
    let mut selected = report.clone();
    selected["mandateChecks"] = json!([mandate_check(
        "facility-reader",
        json!([CLIENT]),
        json!(["registry:facility:read"]),
    )]);
    let err = check(&selected).unwrap_err();
    assert!(matches!(err, Error::BregMandateChecks(ref id) if id.as_str() == "facility-reader"));
    assert_eq!(
        err.to_string(),
        "BReg profile facility-reader permits mandate checks"
    );

    // Selected profile with only mandateChecks (no Record grant) gets the named mandate refusal
    // rather than UnknownBregProfile, while an unknown profile still returns UnknownBregProfile.
    let mut selected_mandate_only = report.clone();
    selected_mandate_only["mandateChecks"] = json!([mandate_check(
        "document-store-mandates",
        json!([CLIENT]),
        json!(["mandates:verify"]),
    )]);
    let err = check_breg_profiles(
        &selected_mandate_only,
        &["document-store-mandates".into()],
        CLIENT,
    )
    .unwrap_err();
    assert!(
        matches!(err, Error::BregMandateChecks(ref id) if id.as_str() == "document-store-mandates")
    );
    assert_eq!(
        err.to_string(),
        "BReg profile document-store-mandates permits mandate checks"
    );
    assert!(matches!(
        check_breg_profiles(&selected_mandate_only, &["typo".into()], CLIENT),
        Err(Error::UnknownBregProfile(ref id)) if id == "typo"
    ));

    // Unselected profile with mandateChecks reachable by the public client's scopes is refused,
    // without assuming requiredPurposes narrows it.
    let mut reachable = report.clone();
    reachable["mandateChecks"] = json!([mandate_check(
        "mandate-verifier",
        json!([CLIENT]),
        json!(["registry:facility:read"]),
    )]);
    let err = check(&reachable).unwrap_err();
    assert!(matches!(err, Error::BregMandateChecks(ref id) if id.as_str() == "mandate-verifier"));
    assert_eq!(
        err.to_string(),
        "BReg profile mandate-verifier permits mandate checks"
    );

    // Reachable non-selected profile with both Record and mandateChecks grants for the same client
    // gets the named mandate refusal rather than BregAlternateProfile.
    let mut reachable_record_and_mandate = report.clone();
    reachable_record_and_mandate["recordTypes"][0]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "alternate-mandate-reader",
            "actorKind": "service",
            "requesterClients": [CLIENT],
            "requiredScopes": ["registry:facility:read"],
            "operations": ["get", "list"],
            "allowCount": false,
            "allowDataExport": false,
            "revisionAccess": false
        }));
    reachable_record_and_mandate["mandateChecks"] = json!([mandate_check(
        "alternate-mandate-reader",
        json!([CLIENT]),
        json!(["registry:facility:read"]),
    )]);
    let err = check(&reachable_record_and_mandate).unwrap_err();
    assert!(
        matches!(err, Error::BregMandateChecks(ref id) if id.as_str() == "alternate-mandate-reader")
    );
    assert_eq!(
        err.to_string(),
        "BReg profile alternate-mandate-reader permits mandate checks"
    );

    // Unrestricted requesterClients and empty requiredScopes are also reachable.
    let mut open = report.clone();
    open["mandateChecks"] = json!([mandate_check("open-mandate-verifier", json!([]), json!([]))]);
    let err = check(&open).unwrap_err();
    assert!(
        matches!(err, Error::BregMandateChecks(ref id) if id.as_str() == "open-mandate-verifier")
    );
    assert_eq!(
        err.to_string(),
        "BReg profile open-mandate-verifier permits mandate checks"
    );

    // Disjoint client but overlapping scope still triggers scope exclusivity against non-selected
    // mandateChecks profiles.
    let mut shared_scope = report.clone();
    shared_scope["mandateChecks"] = json!([mandate_check(
        "mandate-verifier",
        json!(["documents-service"]),
        json!(["registry:facility:read"]),
    )]);
    match check(&shared_scope) {
        Err(Error::BregScope { profiles, lists }) => {
            assert_eq!(
                profiles.iter().map(|id| id.as_str()).collect::<Vec<_>>(),
                vec!["facility-reader"]
            );
            assert!(!lists.is_empty());
        }
        other => panic!("expected BregScope, got {other:?}"),
    }

    // Adding a dedicated public scope allows an overlapping scope on a disjoint client.
    let mut overlap_with_dedicated = shared_scope;
    for record in overlap_with_dedicated["recordTypes"]
        .as_array_mut()
        .unwrap()
    {
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" {
                profile["requiredScopes"] =
                    json!(["registry:facility:read", "registry:facility:public"]);
            }
        }
    }
    let checked = check(&overlap_with_dedicated).unwrap();
    assert_eq!(
        checked.scopes,
        BTreeSet::from([
            "registry:facility:read".into(),
            "registry:facility:public".into(),
        ])
    );

    // Disjoint scopes and disjoint client pass, as do disjoint scopes on an unrestricted client
    // or empty scopes on a disjoint client.
    for (clients, scopes) in [
        (json!(["documents-service"]), json!(["mandates:check"])),
        (json!([]), json!(["mandates:check"])),
        (json!(["documents-service"]), json!([])),
    ] {
        let mut disjoint = report.clone();
        disjoint["mandateChecks"] = json!([mandate_check("mandate-verifier", clients, scopes)]);
        assert!(check(&disjoint).is_ok());
    }

    // Empty resources or missing mandateChecks fail closed as an incomplete report.
    let mut empty_resources = report.clone();
    empty_resources["mandateChecks"] = json!([{
        "profileId": "mandate-verifier",
        "resources": [],
        "actorKind": "service",
        "requesterClients": ["documents-service"],
        "principalClaim": "sub",
        "requiredScopes": ["mandates:check"],
        "requiredPurposes": []
    }]);
    assert_eq!(check(&empty_resources), Err(Error::BregReport));

    let mut missing = report;
    missing.as_object_mut().unwrap().remove("mandateChecks");
    let err = check(&missing).unwrap_err();
    assert_eq!(err, Error::BregReport);
    assert_eq!(
        err.to_string(),
        "BReg did not report complete access authority in its current access explanation"
    );
}

#[test]
fn stated_actor_grants_are_refused_while_own_membership_reads_stay_allowed() {
    let membership_boundary = json!([{
        "field": "operator",
        "membershipRecordType": "membership",
        "membershipKeyField": "operator",
        "principalField": "member",
        "activeField": "active"
    }]);

    // Selected profile with a compiled grant actingFor is refused.
    let mut stated = breg();
    for record in stated["recordTypes"].as_array_mut().unwrap() {
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" {
                profile["actingFor"] = json!({"sourceLabel": "permits-procedure"});
                profile["membershipBoundaries"] = membership_boundary.clone();
            }
        }
    }
    let err = check(&stated).unwrap_err();
    assert!(matches!(err, Error::BregStatedActor(ref id) if id.as_str() == "facility-reader"));
    assert_eq!(
        err.to_string(),
        "BReg profile facility-reader accepts a stated actor"
    );

    // Malformed actingFor on a compiled Record grant (such as rowReach.actingFor metadata shape)
    // is refused as an incomplete report.
    let mut malformed = breg();
    for record in malformed["recordTypes"].as_array_mut().unwrap() {
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" {
                profile["actingFor"] = json!({"keyRecordTypes": ["operator"], "usable": true});
            }
        }
    }
    assert_eq!(check(&malformed), Err(Error::BregReport));

    // Own membership-bound ordinary reads remain allowed even when rowReach reports the unrelated
    // rowReach.actingFor metadata for the same profile.
    let mut own_membership = breg();
    for record in own_membership["recordTypes"].as_array_mut().unwrap() {
        for profile in record["profiles"].as_array_mut().unwrap() {
            if profile["id"] == "facility-reader" {
                profile["membershipBoundaries"] = membership_boundary.clone();
            }
        }
    }
    own_membership["rowReach"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "facility",
            "profile": "facility-reader",
            "sourcePath": "project.accessProfiles[id=facility-reader].permissions.records[recordType=facility]",
            "surface": "record",
            "rows": "membership",
            "rowBoundaries": [],
            "membershipBoundaries": membership_boundary,
            "actingFor": {"keyRecordTypes": ["operator"], "usable": true},
            "ownerOnly": false
        }));
    let checked = check(&own_membership).unwrap();
    assert_eq!(
        checked.scopes,
        BTreeSet::from(["registry:facility:read".into()])
    );

    // An unselected stating profile reachable by the public token is refused as an alternate
    // profile; one with a disjoint client and scope passes.
    let mut unselected_stated = breg();
    unselected_stated["recordTypes"][0]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "coordinator-for-guardians",
            "actorKind": "service",
            "requesterClients": [CLIENT],
            "requiredScopes": ["registry:facility:read"],
            "actingFor": {"sourceLabel": "permits-procedure"},
            "operations": ["get", "list"],
            "allowCount": false,
            "allowDataExport": false,
            "revisionAccess": false
        }));
    assert!(matches!(
        check(&unselected_stated),
        Err(Error::BregAlternateProfile(_))
    ));
    let added = unselected_stated["recordTypes"][0]["profiles"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    added["requesterClients"] = json!(["coordinator-permits"]);
    added["requiredScopes"] = json!(["registry:facility:stated"]);
    assert!(check(&unselected_stated).is_ok());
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
