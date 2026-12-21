// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};

pub(super) fn project() -> Value {
    let mut project = super::membership_fixture::source("facility");
    project["project"]["id"] = json!("membership-writes");
    project["package"] = json!({"sourceRevision":"membership-writes-fixture"});
    project["recordTypes"]["membership"]
        .as_object_mut()
        .unwrap()
        .remove("accessRequirements");
    project["recordTypes"]["membership"]["tombstone"] = json!(true);
    project["recordTypes"]["organization"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"owner","type":"string","maximumLength":80,"classification":"internal"}));
    let facility = &mut project["recordTypes"]["facility"];
    facility["tombstone"] = json!(true);
    facility["batch"] = json!({"maximumItems":4,"maximumBytes":8192});
    facility["constraints"] = json!([{"type":"unique","fields":["label"]}]);
    facility["hooks"] = json!([
        {"phase":"after","id":"facility-created","trigger":"created","projection":["label"],"handler":{"type":"url","destinationId":"record-events"}},
        {"phase":"after","id":"facility-patched","trigger":"patched","projection":["label"],"handler":{"type":"url","destinationId":"record-events"}},
        {"phase":"after","id":"facility-tombstoned","trigger":"tombstoned","projection":["label"],"handler":{"type":"url","destinationId":"record-events"}}
    ]);
    facility["fields"][0]["required"] = json!(false);
    facility["fields"].as_array_mut().unwrap().extend([
        json!({"id":"number","type":"string","maximumLength":32,"required":true,
               "classification":"internal","generate":{"type":"sequence","prefix":"FAC-","minimumDigits":4}}),
        json!({"id":"related","type":"reference","target":"facility","classification":"internal"}),
    ]);
    let membership = json!([{"field":"organization","membership":"membership"}]);
    let claim = json!([{"field":"organization","claim":"organization","operator":"in"}]);
    let writable = json!(["organization", "label", "related"]);
    let readable = json!(["organization", "label", "related", "number"]);
    let operations = json!(["get", "list", "create", "patch", "tombstone", "batch"]);
    project["accessProfiles"]["member"] = json!({
        "principalClaim":"sub","actorKind":"human","requiredScopes":"unrestricted",
        "permissions":{"records":[{
            "recordType":"facility","rowBoundaries": membership.clone(),
            "operations": operations.clone(),"readableFields":readable.clone(),
            "writableFields":writable.clone()
        }]}
    });
    project["accessProfiles"]["claimed"] = json!({
        "principalClaim":"sub","actorKind":"human","requiredScopes":["records:claim"],
        "permissions":{"records":[{
            "recordType":"facility","rowBoundaries":claim.clone(),"operations":operations,
            "readableFields":readable.clone(),"writableFields":writable.clone()
        }]}
    });
    // A direct write names only records the writer can read. The member reads
    // the organisations it belongs to; the claim-bounded writer's facility
    // grant already bounds which organisation it writes, so it reads any.
    project["accessProfiles"]["member"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"recordType":"organization","operations":["get"],"readableFields":["name"],
            "rowBoundaries":[{"field":"id","membership":"membership"}]}),
        );
    project["accessProfiles"]["claimed"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"recordType":"organization","operations":["get"],"readableFields":["name"],
            "rowBoundaries":"unrestricted"}),
        );
    for (id, fields) in [
        ("observer", json!(["organization", "label"])),
        ("limited", json!(["label"])),
    ] {
        project["accessProfiles"][id] = json!({
            "principalClaim":"sub","actorKind":"human","requiredScopes":"unrestricted",
            "permissions":{"records":[{
                "recordType":"facility","rowBoundaries":"unrestricted",
                "operations":["get"],"readableFields": fields
            }]}
        });
    }
    let steward = &mut project["accessProfiles"]["steward"];
    steward["principalClaim"] = json!("sub");
    steward["permissions"]["records"][0]["writableFields"] = json!(["name", "owner"]);
    steward["permissions"]["records"][1]["operations"] =
        json!(["create", "get", "patch", "tombstone"]);
    steward["permissions"]["records"][2]["readableFields"] = readable;
    steward["permissions"]["records"][2]["writableFields"] = writable;
    let reference = |id: &str, target: &str, required| {
        json!({"id":id,"type":"reference","target":target,"required":required,
               "classification":"internal"})
    };
    let label = || {
        json!({"id":"label","type":"string","maximumLength":80,"required":true,
               "classification":"internal"})
    };
    project["actions"] = json!({
        "register-facility": {
            "execution":{"mode":"immediate"},
            "inputs":[reference("organization","organization",true),reference("related","facility",false),label()],
            "plan":{"type":"fixed","effects":[{"id":"register","target":{"recordType":"facility"},
                "operation":"create","set":{"organization":{"fromInput":"organization"},
                "related":{"fromInput":"related"},"label":{"fromInput":"label"}}}]}
        },
        "close-facility": {
            "execution":{"mode":"immediate","concurrency":"current-revision"},
            "inputs":[reference("facility","facility",true)],
            "commitGuards":{"targets":[{"input":"facility","when":{"field":"label","equals":"open"},
                "reason":"facility-not-open"}]},
            "plan":{"type":"fixed","effects":[{"id":"close","target":{"fromInput":"facility"},
                "operation":"patch","set":{"label":{"value":"closed"}}}]}
        },
        "move-facility": {
            "execution":{"mode":"immediate"},
            "inputs":[reference("facility","facility",true),reference("organization","organization",true)],
            "commitGuards":{"targets":[{"input":"facility","revision":"unchanged"}]},
            "plan":{"type":"fixed","effects":[{"id":"move","target":{"fromInput":"facility"},
                "operation":"patch","set":{"organization":{"fromInput":"organization"}}}]}
        }
    });
    project["actions"]["register-pair"] = json!({
        "execution":{"mode":"immediate"},
        "inputs":[reference("first","organization",true),reference("second","organization",true)],
        "plan":{"type":"fixed","effects":[
            {"id":"first","target":{"recordType":"facility"},"operation":"create",
             "set":{"organization":{"fromInput":"first"},"label":{"value":"existing-label"}}},
            {"id":"second","target":{"recordType":"facility"},"operation":"create",
             "set":{"organization":{"fromInput":"second"},"label":{"value":"pair-second"}}}
        ]}
    });
    project["actions"]["retire-membership-and-register"] = json!({
        "execution":{"mode":"immediate","concurrency":"current-revision"},
        "inputs":[reference("organization","organization",true), reference("membership","membership",true), label()],
        "commitGuards":{"targets":[{"input":"membership","when":{"field":"active","equals":true}}]},
        "plan":{"type":"fixed","effects":[
            {"id":"register","target":{"recordType":"facility"},"operation":"create",
             "set":{"organization":{"fromInput":"organization"},"label":{"fromInput":"label"}}},
            {"id":"retire","target":{"fromInput":"membership"},"operation":"patch",
             "set":{"active":{"value":false}}}
        ]}
    });
    let register_then_retire = project["actions"]["retire-membership-and-register"].clone();
    project["actions"]["retire-membership-and-register"]["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    project["actions"]["register-and-retire-membership"] = register_then_retire;
    project["actions"]["register-in-created-organization"] = json!({
        "execution":{"mode":"immediate"},
        "inputs":[label()],
        "plan":{"type":"fixed","effects":[
            {"id":"organization","target":{"recordType":"organization"},"operation":"create",
             "set":{"name":{"fromInput":"label"}}},
            {"id":"register","target":{"recordType":"facility"},"operation":"create",
             "set":{"organization":{"fromEffect":"organization"},"label":{"fromInput":"label"}}}
        ]}
    });
    project["accessProfiles"]["maintainer"] = json!({
        "principalClaim":"sub","actorKind":"human","requiredScopes":["records:retire"],
        "permissions":{"actions":[
            {"action":"retire-membership-and-register","operations":["invoke"],"results":["register","retire"],
             "targets":[
                {"recordType":"facility","rowBoundaries":membership.clone()},
                {"recordType":"membership","rowBoundaries":"unrestricted"},
                {"recordType":"organization","rowBoundaries":"unrestricted"}
             ]},
            {"action":"register-in-created-organization","operations":["invoke"],"results":["organization","register"],
             "targets":[
                {"recordType":"facility","rowBoundaries":membership.clone()},
                {"recordType":"organization","rowBoundaries":"unrestricted"}
             ]}
        ]}
    });
    let mut register_then_retire =
        project["accessProfiles"]["maintainer"]["permissions"]["actions"][0].clone();
    register_then_retire["action"] = json!("register-and-retire-membership");
    project["accessProfiles"]["maintainer"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(register_then_retire);
    for (id, bounds) in [
        ("member", membership.clone()),
        ("claimed", claim.clone()),
        ("observer", membership.clone()),
        ("limited", membership),
    ] {
        project["accessProfiles"][id]["permissions"]["actions"] = Value::Array(
            [
                ("register-facility", "register", true),
                ("close-facility", "close", false),
                ("move-facility", "move", true),
            ]
            .into_iter()
            .map(|(action, result, uses_organization)| {
                let mut targets = vec![json!({"recordType":"facility","rowBoundaries":bounds})];
                if uses_organization {
                    let owner = json!([{"field":"owner","claim":"sub","operator":"equals"}]);
                    targets.push(json!({"recordType":"organization","rowBoundaries":owner}));
                }
                json!({"action":action,"operations":["invoke"],"targets":targets,"results":[result]})
            })
            .collect(),
        );
    }
    let mut claim_observer = project["accessProfiles"]["observer"].clone();
    claim_observer["requiredScopes"] = json!(["records:claim"]);
    claim_observer["permissions"]["actions"] = json!([{
        "action":"close-facility","operations":["invoke"],"results":["close"],
        "targets":[{"recordType":"facility","rowBoundaries":claim}]
    }]);
    project["accessProfiles"]["claim-observer"] = claim_observer;
    project["accessProfiles"]["member"]["permissions"]["actions"].as_array_mut().unwrap().push(
        json!({"action":"register-pair","operations":["invoke"],"results":["first","second"],
            "targets":[{"recordType":"facility","rowBoundaries":[{"field":"organization","membership":"membership"}]},
                {"recordType":"organization","rowBoundaries":[{"field":"owner","claim":"sub","operator":"equals"}]}]}),
    );
    project["recordTypes"]["membership"]["membership"]["profiles"] =
        json!(["member", "observer", "limited", "maintainer"]);
    project
}

/// The write fixture with the same membership and claim twins on Proposal grants.
pub(super) fn proposal_project() -> Value {
    let mut project = project();
    for (immediate, proposal) in [
        ("register-facility", "propose-facility"),
        ("move-facility", "propose-move"),
    ] {
        let mut action = project["actions"][immediate].clone();
        if immediate == "register-facility" {
            action["inputs"]
                .as_array_mut()
                .unwrap()
                .retain(|input| input["id"] != "related");
            action["plan"]["effects"][0]["set"]
                .as_object_mut()
                .unwrap()
                .remove("related");
        }
        let inputs: Vec<_> = action["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|input| input["id"].clone())
            .collect();
        action["execution"] = json!({
            "mode":"proposal","proposal":{
                "review":{"type":"none"},"application":{"mode":"manual"},
                "retention":{"mode":"operator-erase"}
            }
        });
        project["actions"][proposal] = action;
        for profile in ["member", "claimed"] {
            let permissions = project["accessProfiles"][profile]["permissions"]
                .as_object_mut()
                .unwrap();
            let targets = permissions["actions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|grant| grant["action"] == immediate)
                .unwrap()["targets"]
                .clone();
            permissions
                .get_mut("actions")
                .unwrap()
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "action":proposal,"operations":["start"],"targets":targets
                }));
            permissions
                .entry("proposals")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "action":proposal,
                    "operations":["get","list","edit","submit","cancel","apply"],
                    "party":"owner","readableInputs":inputs,"targets":targets
                }));
        }
    }
    project
}

/// The write fixture with an organisation steward: a `stewardship` leaf only
/// the registrar (`steward` here, the unrestricted writer) writes, an
/// `organisation-steward` profile bounded by it, and the two Actions through
/// which that profile changes members.
// Only the membership journeys use the steward project; postgres_proposal
// includes this module for its Proposal project.
#[allow(dead_code)]
pub(super) fn steward_project() -> Value {
    let mut project = project();
    let mut stewardship = project["recordTypes"]["membership"].clone();
    stewardship["route"] = json!("stewardships");
    stewardship["indexes"][0]["id"] = json!("stewardship-principal-key");
    stewardship["membership"]["profiles"] = json!(["organisation-steward"]);
    project["recordTypes"]["stewardship"] = stewardship;
    project["accessProfiles"]["steward"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType":"stewardship","rowBoundaries":"unrestricted",
            "operations":["create","get","patch","tombstone"],
            "readableFields":["organization","principal","active"],
            "writableFields":["organization","principal","active"]
        }));
    project["actions"]["appoint-member"] = json!({
        "execution":{"mode":"immediate"},
        "inputs":[
            {"id":"organization","type":"reference","target":"organization","required":true,
             "classification":"internal"},
            {"id":"principal","type":"string","maximumLength":80,"required":true,
             "classification":"restricted"}
        ],
        "plan":{"type":"fixed","effects":[{
            "id":"membership","target":{"recordType":"membership"},"operation":"create",
            "set":{"organization":{"fromInput":"organization"},
                   "principal":{"fromInput":"principal"},"active":{"value":true}}
        }]}
    });
    project["actions"]["remove-member"] = json!({
        "execution":{"mode":"immediate","concurrency":"current-revision"},
        "inputs":[{"id":"membership","type":"reference","target":"membership","required":true,
                   "classification":"internal"}],
        "commitGuards":{"targets":[{"input":"membership","when":{"field":"active","equals":true},
                                           "reason":"membership-inactive"}]},
        "plan":{"type":"fixed","effects":[{
            "id":"membership","target":{"fromInput":"membership"},"operation":"patch",
            "set":{"active":{"value":false}}
        }]}
    });
    let bounded = json!([{"field":"organization","membership":"stewardship"}]);
    let own = json!([{"field":"id","membership":"stewardship"}]);
    project["accessProfiles"]["organisation-steward"] = json!({
        "principalClaim":"sub","actorKind":"human","requiredScopes":["stewardship:manage"],
        "permissions":{
            "records":[
                {"recordType":"organization","rowBoundaries":own.clone(),
                 "operations":["get","list"],"readableFields":["name"]},
                {"recordType":"membership","rowBoundaries":bounded.clone(),
                 "operations":["get","list"],"readableFields":["organization","principal","active"]}
            ],
            "actions":[
                {"action":"appoint-member","operations":["invoke"],"results":["membership"],
                 "targets":[{"recordType":"membership","rowBoundaries":bounded.clone()},
                            {"recordType":"organization","rowBoundaries":own}]},
                {"action":"remove-member","operations":["invoke"],"results":["membership"],
                 "targets":[{"recordType":"membership","rowBoundaries":bounded}]}
            ]
        }
    });
    project
}
