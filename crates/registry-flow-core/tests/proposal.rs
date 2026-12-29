// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::verify_provider;
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};

const SOURCE: &str = "breg.records";

fn descriptor(verb: &str) -> Value {
    let observing = verb == "wait";
    let mut op = json!({
        "activity": "proposal-operation", "recipient": "registry", "purpose": "filing",
        "settings":{"action":"amend","version":"R2"},
        "inputs":{}, "origins":{}, "outputs":{},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"none",
            "maximumAttempts":1,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":3600}
    });
    let handle = json!({
        "proposalId":{"type":"reference","basis":"confirmed","resource":{
            "kind":"proposal","source":SOURCE,"name":"amend"}},
        "revision":{"type":"integer","minimum":1,"maximum":9007199254740991i64,"basis":"confirmed"},
        "submissionVersion":{"type":"integer","minimum":1,"maximum":4294967295u32,"basis":"confirmed"}
    });
    op["outputs"] = handle.clone();
    if verb != "start" {
        op["inputs"] = handle;
        for field in ["proposalId", "revision", "submissionVersion"] {
            op["origins"][field] = json!({"provider":SOURCE,"operation":"prior",
                "settings":{"action":"amend","version":"R2"},"group":"handle","field":field});
        }
    }
    if observing {
        op["activity"] = json!("await-proposal");
        op["wait"] = json!({"until":"ask-or-resolution","applicationMode":"manual",
            "reconciliationIntervalSeconds":5,"maximumProposalWaitSeconds":90});
        op["recovery"]["method"] = json!("read");
        op["recovery"].as_object_mut().unwrap().remove("settlement");
        op["outputs"]["status"] = json!({"type":"code","basis":"confirmed","codes":[
            "applied","rejected","cancelled","changes-requested","needs-resubmission",
            "superseded","ask-open","ready-to-apply"]});
        op["outputs"]["askId"] = json!({"type":"reference","basis":"confirmed","on":["ask-open"]});
        op["correlates"] =
            json!({"proposalId":"proposalId","submissionVersion":"submissionVersion"});
    } else {
        op["proposal"] = json!({"command":verb});
        for field in ["proposalId", "revision", "submissionVersion"] {
            op["outputs"][field]["on"] = json!(["committed"]);
        }
        op["outputs"]["status"] = json!({"type":"code","basis":"confirmed",
            "codes":["committed","refused","conflict"]});
        if matches!(verb, "start" | "edit" | "revise" | "rebase") {
            op["proposal"]["inputs"] = json!({"value":"newValue"});
            op["inputs"]["newValue"] =
                json!({"type":"string","basis":"proposed","maximumLength":40});
        }
        if matches!(verb, "message" | "answer") {
            op["inputs"]["text"] = json!({"type":"string","basis":"proposed",
                "maximumLength":2000,"maximumUtf8Bytes":2000});
        }
        if verb == "answer" {
            op["inputs"]["askId"] = json!({"type":"reference","basis":"confirmed"});
            op["origins"]["askId"] = op["origins"]["proposalId"].clone();
            op["origins"]["askId"]["field"] = json!("askId");
        }
        if verb == "add" {
            op["proposal"]["slot"] = json!("support");
            op["proposal"]["contentType"] = json!("text/plain");
            op["inputs"]["content"] =
                json!({"type":"string","basis":"proposed","maximumLength":480});
        }
    }
    json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":SOURCE,"version":"2","operations":{"step":[op]}})
}

fn accepts(provider: &Value) -> bool {
    let bytes = serde_json::to_vec(provider).unwrap();
    verify_provider(&bytes, SOURCE, &sha256_uri(&bytes)).is_ok()
}

#[test]
fn admits_the_eleven_commands_and_one_read_only_wait_on_v2_only() {
    for verb in [
        "start", "edit", "submit", "add", "answer", "message", "revise", "rebase", "retry",
        "cancel", "apply", "wait",
    ] {
        let mut provider = descriptor(verb);
        assert!(accepts(&provider), "missing {verb}");
        provider["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha1");
        assert!(!accepts(&provider));
    }
}

#[test]
fn rejects_broadened_authority_or_incomplete_projection() {
    for (verb, path, value) in [
        ("start", "/proposal/command", json!("Start")),
        ("edit", "/proposal/actor", json!("staff")),
        ("retry", "/recovery/settlement", json!("manual")),
        ("submit", "/settings/action", json!("Amend")),
        ("submit", "/settings/version", json!("r2")),
        ("submit", "/settings/Version", json!("R2")),
        (
            "submit",
            "/inputs/proposalId/resource/source",
            json!("breg.another"),
        ),
        ("cancel", "/inputs/revision/basis", json!("proposed")),
        ("cancel", "/inputs/revision/step", json!(2)),
        ("rebase", "/origins/revision/group", json!("other")),
        (
            "apply",
            "/inputs/approval",
            json!({"type":"boolean","basis":"confirmed"}),
        ),
        ("answer", "/origins/askId/operation", json!("unrelated")),
        ("message", "/inputs/text/maximumUtf8Bytes", json!(2001)),
        ("add", "/proposal/contentType", json!(null)),
        ("wait", "/wait/maximumProposalWaitSeconds", json!(0)),
        ("wait", "/wait/reconciliationIntervalSeconds", json!(91)),
        ("wait", "/wait/until", json!("settlement")),
        ("wait", "/wait/applicationMode", json!("automatic")),
        ("wait", "/wait/hookProof", json!(true)),
        ("wait", "/outputs/askId/on", json!([])),
        (
            "wait",
            "/outputs/approval",
            json!({"type":"boolean","basis":"confirmed"}),
        ),
    ] {
        let mut provider = descriptor(verb);
        let (base, key) = path.rsplit_once('/').unwrap();
        provider["operations"]["step"][0].pointer_mut(base).unwrap()[key] = value;
        assert!(!accepts(&provider), "{verb} {path}");
    }
}

#[test]
fn settlement_and_automatic_modes_do_not_export_ready_or_invent_approval() {
    for until in ["resolution", "settlement", "ask-or-resolution"] {
        for mode in ["manual", "automatic"] {
            let mut export = descriptor("wait");
            let op = &mut export["operations"]["step"][0];
            op["wait"]["until"] = json!(until);
            op["wait"]["applicationMode"] = json!(mode);
            if until != "ask-or-resolution" {
                op["outputs"].as_object_mut().unwrap().remove("askId");
            }
            op["outputs"]["status"]["codes"]
                .as_array_mut()
                .unwrap()
                .retain(|status| {
                    (status != "ask-open" || until == "ask-or-resolution")
                        && (status != "ready-to-apply" || until != "settlement" && mode == "manual")
                });
            assert!(accepts(&export), "{mode} {until}");
            export["operations"]["step"][0]["outputs"]["status"]["codes"]
                .as_array_mut()
                .unwrap()
                .push(json!("approved"));
            assert!(!accepts(&export));
        }
    }
}

#[cfg(feature = "schema")]
#[test]
fn both_provider_blocks_are_closed_with_bounded_waits() {
    use registry_flow_core::proposal::{Command, Wait};
    let wait = json!(schemars::schema_for!(Wait));
    assert_eq!(wait["additionalProperties"], false);
    assert_eq!(wait["required"].as_array().unwrap().len(), 4);
    assert_eq!(
        wait["properties"]["maximumProposalWaitSeconds"]["maximum"],
        31536000
    );
    let mut old = descriptor("wait");
    let wait = &mut old["operations"]["step"][0]["wait"];
    wait["maximumWaitSeconds"] = wait
        .as_object_mut()
        .unwrap()
        .remove("maximumProposalWaitSeconds")
        .unwrap();
    assert!(!accepts(&old));
    let command = json!(schemars::schema_for!(Command));
    assert_eq!(command["additionalProperties"], false);
    assert_eq!(command["required"], json!(["command"]));
}

#[test]
fn existing_current_read_can_supply_a_renamed_handle_only_as_one_group() {
    let mut p = descriptor("wait");
    for (name, field) in [
        ("proposalId", "proposal"),
        ("revision", "proposalRevision"),
        ("submissionVersion", "submissionVersion"),
    ] {
        let o = &mut p["operations"]["step"][0]["origins"][name];
        o["field"] = json!(field);
        o["settings"] = json!({"projection":"current"});
    }
    assert!(accepts(&p));
    p["operations"]["step"][0]["origins"]["revision"]["settings"] = json!({"projection":"other"});
    assert!(!accepts(&p));
}
