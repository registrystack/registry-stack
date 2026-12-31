// SPDX-License-Identifier: Apache-2.0
#[path = "support/projects.rs"]
mod projects;
#[path = "support/replies.rs"]
mod replies;
#[path = "support/serial.rs"]
mod serial;
use registry_flow_core::{load, load_sources, Index, Project};
use serde_json::{json, Value};
use std::path::Path;

fn starter(name: &str) -> Project {
    load(projects::path(name)).unwrap()
}
fn replace(files: &mut Index<Vec<u8>>, name: &str, before: &str, after: &str) {
    let text = std::str::from_utf8(&files[name]).unwrap();
    assert!(text.contains(before), "{before}");
    files.insert(
        name.to_string(),
        text.replacen(before, after, 1).into_bytes(),
    );
}
fn update(files: &mut Index<Vec<u8>>, name: &str, f: impl FnOnce(&mut Value)) {
    let mut value: Value = serde_json::from_slice(&files[name]).unwrap();
    f(&mut value);
    files.insert(name.to_string(), serde_json::to_vec_pretty(&value).unwrap());
}
const PERMIT: &str = "processes/issue.bpmn";
const FEE: &str = "decisions/fee_band.dmn";
const REGISTER: &str = "contracts/providers/breg.events.json";
const OFFICES: &str = "contracts/providers/casework.municipal.json";

#[test]
fn permit_refusal_preserves_the_exact_public_reason_within_the_utf8_limit() {
    let project = starter("permit");
    let example = &project.examples["examples/refused.json"];
    let replay = |reason: Value| {
        let mut replies = replies::replies(&project, "refused");
        replies.get_mut("review").unwrap()["publicReason"] = reason;
        serial::run(&project.plan, "permit_issue", &example.input, &replies)
    };
    for reason in [
        "a".repeat(129),
        "a".repeat(2000),
        "🌏".repeat(500),
        format!(" {} ", "e\u{301}".repeat(666)),
    ] {
        let result = replay(json!(reason)).unwrap();
        assert_eq!(result.end.as_deref(), Some("refused"));
        assert_eq!(result.output, json!({"reason":reason}));
        assert!(result.next.is_none());
        assert_eq!(result.calls.len(), 2);
    }
    for reason in [
        json!("a".repeat(2001)),
        json!(format!("{}!", "🌏".repeat(500))),
        json!(""),
        json!(" \u{2003} "),
        json!("line\nbreak"),
        json!("a\u{85}b"),
        json!(null),
        json!(12),
    ] {
        let error = replay(reason).unwrap_err();
        assert_eq!(error.code, "flow.value.invalid");
        assert_eq!(error.field, "review.publicReason");
    }
}

#[test]
fn string_mappings_prove_character_and_utf8_limits_before_dispatch() {
    let mut files = starter("permit").sources().clone();
    // Up to 80 Unicode scalar values can require 320 UTF-8 bytes.
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["inputs"]["venue"]["maximumUtf8Bytes"] = json!(319);
    });
    assert_eq!(
        load_sources(files.clone()).unwrap_err()[0].field,
        "review.venue"
    );
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["inputs"]["venue"]["maximumUtf8Bytes"] = json!(320);
    });
    load_sources(files.clone()).unwrap();
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["inputs"]["venue"]["nonblankWithoutControls"] = json!(true);
    });
    assert_eq!(
        load_sources(files.clone()).unwrap_err()[0].field,
        "review.venue"
    );
    update(&mut files, REGISTER, |v| {
        let venue = &mut v["operations"]["read"][0]["outputs"]["venue"];
        venue["nonblankWithoutControls"] = json!(true);
        venue["maximumUtf8Bytes"] = json!(240);
    });
    load_sources(files.clone()).unwrap();
    update(&mut files, REGISTER, |v| {
        v["operations"]["read"][0]["outputs"]["venue"]["allowEmpty"] = json!(true);
    });
    assert!(load_sources(files).is_err());
}

#[test]
fn permit_reason_contract_revision_requires_fresh_approval() {
    use registry_platform_config::service_roles::decode_service_roles;
    let current = starter("permit");
    let mut files = current.sources().clone();
    update(&mut files, OFFICES, |v| {
        v["version"] = json!("1");
        let field = v["operations"]["review"][0]["outputs"]["publicReason"]
            .as_object_mut()
            .unwrap();
        field.insert("maximumLength".into(), json!(128));
        field.remove("maximumUtf8Bytes");
        field.remove("nonblankWithoutControls");
    });
    let previous = load_sources(files).unwrap();
    let roles = decode_service_roles(
        "service.yaml",
        br#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  permit-worker:
    actorKind: service
    accessProfiles: {breg: [permit_review, permit_issuer], casework: [producer]}
"#,
    )
    .unwrap();
    let trusted = previous
        .plan
        .contracts
        .iter()
        .map(|(alias, c)| {
            (
                c.provider.clone(),
                previous.plan.provider_digests[alias].clone(),
            )
        })
        .collect();
    previous.plan.check_installation(&roles, &trusted).unwrap();
    assert!(current.plan.check_installation(&roles, &trusted).is_err());
    assert_ne!(
        current.plan.contracts["offices"].version,
        previous.plan.contracts["offices"].version
    );
    let review = current.review(&previous);
    assert_eq!(review.contracts, ["offices"]);
    assert!(review.processes.contains_key("permit_issue"));
    assert!(review.expectations.is_empty());
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("permit");
    let digest = current.build(&path).unwrap();
    assert!(registry_flow_core::verify(&path, &previous.digest().unwrap()).is_err());
    registry_flow_core::verify(&path, &digest).unwrap();
}

#[test]
fn timer_needs_authoritative_expiry_and_never_exposes_a_result_on_the_expiry_exit() {
    let mut files = starter("permit").sources().clone();
    replace(
        &mut files,
        PERMIT,
        "</process>",
        r#"
    <boundaryEvent id="limit" attachedToRef="review" cancelActivity="true">
      <timerEventDefinition><timeDuration>P30D</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <endEvent id="timed_out" name="Timed out"/>
    <sequenceFlow id="s8" sourceRef="limit" targetRef="timed_out"/>
    </process>"#,
    );
    assert_eq!(
        load_sources(files.clone()).unwrap_err()[0].code,
        "flow.timer.capability"
    );
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["enforcesExpiry"] = json!(true)
    });
    let p = load_sources(files.clone()).unwrap();
    let e = &p.examples["examples/refused.json"];
    let mut replies = replies::replies(&p, "refused");
    replies.remove("review");
    let run = |r: &Index<Value>| serial::run(&p.plan, "permit_issue", &e.input, r);
    assert_eq!(
        run(&replies).unwrap().next.unwrap().deadline_seconds,
        Some(2_592_000)
    );
    replies.insert("review".into(), json!({"status":"expired"}));
    assert_eq!(run(&replies).unwrap().end.as_deref(), Some("timed_out"));
    for status in ["withdrawn", "failed", "waiting"] {
        replies.insert("review".into(), json!({"status":status}));
        assert!(run(&replies).is_err());
    }
    replies.insert(
        "review".into(),
        json!({"status":"expired","receipt":"fixture:stale"}),
    );
    assert!(run(&replies).is_err());
    replace(
        &mut files,
        PERMIT,
        r#"name="Timed out"/>"#,
        r#"name="Timed out"><extensionElements><flow:output name="reason" from="review.publicReason"/></extensionElements></endEvent>"#,
    );
    assert_eq!(
        load_sources(files).unwrap_err()[0].field,
        "timed_out.reason"
    );
}

#[test]
fn an_unbounded_arrow_back_names_the_step_and_how_to_bound_it() {
    const ASK: &str = "processes/check_file.bpmn";
    let source = starter("renewal-sites").sources().clone();
    let refused = |changes: &[(&str, &str)]| {
        let mut files = source.clone();
        for (before, after) in changes {
            replace(&mut files, ASK, before, after);
        }
        load_sources(files).unwrap_err().remove(0)
    };
    // Without an answer the flow asks again, and no longer goes to the merge "missing".
    let without_missing = [
        (
            r#"<exclusiveGateway id="missing" gatewayDirection="Converging"/>"#,
            "",
        ),
        (
            r#"sourceRef="result" targetRef="missing""#,
            r#"sourceRef="result" targetRef="unavailable""#,
        ),
        (
            r#"<sequenceFlow id="unfinished" sourceRef="missing" targetRef="unavailable"/>"#,
            "",
        ),
    ];
    let merge = (
        r#"sourceRef="begin" targetRef="ask"/>"#,
        r#"sourceRef="begin" targetRef="again"/>
    <exclusiveGateway id="again"/>
    <sequenceFlow id="enter" sourceRef="again" targetRef="ask"/>"#,
    );
    let timer = (
        "</userTask>",
        r#"</userTask>
    <boundaryEvent id="late" attachedToRef="ask">
      <timerEventDefinition><timeDuration>P30D</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <sequenceFlow id="ask_again" sourceRef="late" targetRef="again"/>"#,
    );
    let no_answer = r#"sourceRef="answered" targetRef="missing""#;
    let mut direct = without_missing.to_vec();
    direct.push((no_answer, r#"sourceRef="answered" targetRef="ask""#));
    // The usual drawing of a round, with a merge before the question.
    let mut round = without_missing.to_vec();
    round.extend([
        (no_answer, r#"sourceRef="answered" targetRef="again""#),
        merge,
    ]);
    for (changes, arrow, step) in [
        (direct, "no_answer", "ask"),
        (round, "no_answer", "again"),
        // The way back can begin at an event on the edge of a step.
        (vec![timer, merge], "ask_again", "again"),
    ] {
        let found = refused(&changes);
        assert_eq!(found.code, "flow.route.invalid");
        assert_eq!(found.object_id, arrow);
        assert_eq!(
            found.message,
            format!("An arrow leads back to \"{step}\" without a bounded merge.")
        );
        let fix = if step == "ask" {
            "Put an exclusive merge before this step and return to it. Set flow:maximumRounds and flow:exhausted in v1alpha2."
        } else {
            "Set flow:maximumRounds on the merge and name a drawn exit with flow:exhausted in v1alpha2."
        };
        assert_eq!(found.suggested_action, fix);
    }
    // Without an arrow back, a result that has no route keeps its own message.
    let found = refused(&[(r#"ask.finding = "unavailable""#, r#"ask.finding = "clear""#)]);
    assert_eq!(found.code, "flow.route.invalid");
    assert_eq!(
        found.message,
        "This route is incomplete, ambiguous, cyclic or unreachable."
    );
}

#[test]
fn no_receipt_on_refusal_or_missing_initiator_and_no_unmodelled_calls() {
    let p = starter("permit");
    let e = &p.examples["examples/refused.json"];
    for field in ["initiator", "application", "day", "venue"] {
        let mut replies = replies::replies(&p, "refused");
        replies
            .get_mut("read")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field);
        let d = serial::run(&p.plan, "permit_issue", &e.input, &replies).unwrap_err();
        assert_eq!(d.field, format!("read.{field}"));
        let report = serde_json::to_string(&d).unwrap();
        assert!(!report.contains("East Hall") && !report.contains("fixture:"));
    }
    let mut replies = replies::replies(&p, "refused");
    replies.get_mut("review").unwrap()["receipt"] = json!("fixture:other");
    assert!(serial::run(&p.plan, "permit_issue", &e.input, &replies).is_err());
    let mut files = p.sources().clone();
    update(&mut files, "examples/refused.json", |v| {
        v["expect"]["calls"][1]["values"]
            .as_object_mut()
            .unwrap()
            .remove("day");
        v["expect"]["calls"][0]["values"]["credential"] = json!("wrong");
        v["expect"]["output"] = json!({});
    });
    let r = load_sources(files.clone()).unwrap().test();
    assert!(r.diagnostics.iter().any(|d| d.field == "read.credential"));
    update(&mut files, "examples/refused.json", |v| {
        v["expect"]["calls"][0]["values"]
            .as_object_mut()
            .unwrap()
            .remove("credential");
    });
    let r = load_sources(files).unwrap().test();
    for field in ["review.day", "refused.reason"] {
        assert!(r.diagnostics.iter().any(|d| d.field == field), "{field}")
    }
    let mut extra = replies::replies(&p, "refused");
    extra.insert(
        "issue".into(),
        json!({"status":"committed","permit":"fixture:forbidden"}),
    );
    assert!(serial::run(&p.plan, "permit_issue", &e.input, &extra).is_err());
}

#[test]
fn rejection_is_at_the_mapping_when_a_provider_changes_its_type() {
    let mut files = starter("permit").sources().clone();
    update(&mut files, REGISTER, |v| {
        v["operations"]["read"][0]["outputs"]["socialLevel"] = json!({"type":"string","basis":"confirmed","on":["current"],"optional":true,"maximumLength":12})
    });
    assert_eq!(load_sources(files).unwrap_err()[0].field, "fee.level");
}

#[test]
fn origins_are_producer_identity_not_value_or_type() {
    let base = starter("permit");
    let mut files = base.sources().clone();
    let xml = std::str::from_utf8(&files[PERMIT]).unwrap();
    let task = xml[xml.find("<businessRuleTask").unwrap()
        ..xml.find("</businessRuleTask>").unwrap() + "</businessRuleTask>".len()]
        .replace("id=\"fee\"", "id=\"other\"");
    replace(&mut files,PERMIT,"</process>",&format!("{task}\n<sequenceFlow id=\"next_fee\" sourceRef=\"other\" targetRef=\"rate\"/></process>"));
    replace(
        &mut files,
        PERMIT,
        "targetRef=\"rate\"",
        "targetRef=\"other\"",
    );
    assert!(load_sources(files.clone()).is_ok());
    replace(
        &mut files,
        PERMIT,
        r#"name="approval" from="review.receipt"/>
          <flow:input name="band" from="fee.band""#,
        r#"name="approval" from="review.receipt"/>
          <flow:input name="band" from="other.band""#,
    );
    assert_eq!(load_sources(files).unwrap_err()[0].field, "issue.band");
    for (before, after, field) in [
        (
            "from=\"read.application\"",
            "from=\"start.recordId\"",
            "review.subject",
        ),
        (
            "from=\"review.receipt\"",
            "value=\"fixture:approval\"",
            "issue.approval",
        ),
        ("from=\"read.socialLevel\"", "value=\"3\"", "fee.level"),
        ("from=\"start.revision\"", "value=\"2\"", "read.revision"),
        (
            "name=\"application\" from=\"read.application\"",
            "name=\"application\" from=\"start.recordId\"",
            "issue.application",
        ),
    ] {
        let mut files = base.sources().clone();
        replace(&mut files, PERMIT, before, after);
        assert!(
            load_sources(files)
                .unwrap_err()
                .iter()
                .any(|d| d.field == field),
            "{field}"
        );
    }
}

#[test]
fn proof_names_the_missing_or_double_covered_point_and_both_conflicting_rows() {
    for (pattern, code, count) in [
        ("[2..5]", "flow.decision.overlap", 2),
        ("[4..5]", "flow.decision.gap", 0),
    ] {
        let mut files = starter("quote").sources().clone();
        replace(&mut files, FEE, "[3..5]", pattern);
        let d = load_sources(files).unwrap_err().remove(0);
        assert_eq!(d.code, code);
        let witness = d.counterexample.unwrap();
        assert_eq!(witness["inputs"]["level"], if count == 0 { 3 } else { 2 });
        assert_eq!(witness["rules"].as_array().unwrap().len(), count);
    }
    for (before, after) in [
        ("[3..5]", "[3..4.5]"),
        ("[3..5]", "(2..6) + 1"),
        ("UNIQUE", "FIRST"),
        ("&lt;= 1", "=&lt;= 1"),
        ("null", "-"),
        ("null", "1"),
        ("null", "null or 1"),
    ] {
        let mut files = starter("quote").sources().clone();
        replace(&mut files, FEE, before, after);
        assert!(load_sources(files).is_err(), "{after}");
    }
}

#[test]
fn typed_multi_column_tables_include_false_zero_and_missing() {
    let mut files = starter("quote").sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let schema = "contracts/requests/quote.schema.json";
    update(&mut files, schema, |v| {
        v["properties"]["urban"] = json!({"type":"boolean"});
        v["properties"]["zone"] = json!({"type":"string","enum":["east","west"]});
        v["required"] = json!(["urban", "zone"]);
    });
    replace(
        &mut files,
        "processes/quote.bpmn",
        "</flow:decision>",
        r#"<flow:input name="urban" from="start.urban"/><flow:input name="zone" from="start.zone"/></flow:decision>"#,
    );
    let initial = String::from_utf8(files[FEE].clone()).unwrap();
    let mut d=initial.split("<rule").next().unwrap().replace("<output id=",r#"<input id="urban"><inputExpression typeRef="boolean"><text>urban</text></inputExpression></input>
    <input id="zone"><inputExpression typeRef="string"><text>zone</text></inputExpression></input>
    <output id="#);
    for (id, a, b, c, r) in [
        ("none", "null", "-", "-", "missing"),
        ("small", "&lt;= 0", "-", "-", "unlisted"),
        ("rural", "&gt; 0", "false", "-", "lower"),
        ("town", "&gt; 0", "true", "\"east\"", "higher"),
        ("village", "&gt; 0", "true", "\"west\"", "lower"),
    ] {
        d.push_str(&format!("<rule id=\"{id}\"><inputEntry><text>{a}</text></inputEntry><inputEntry><text>{b}</text></inputEntry><inputEntry><text>{c}</text></inputEntry><outputEntry><text>\"{r}\"</text></outputEntry></rule>"));
    }
    d.push_str("</decisionTable></decision></definitions>");
    files.insert(FEE.into(), d.into_bytes());
    let p = load_sources(files.clone()).unwrap();
    for (input, rule) in [
        (json!({"zone":"east","urban":false}), "none"),
        (json!({"zone":"east","urban":false,"level":0}), "small"),
        (json!({"zone":"west","urban":false,"level":1}), "rural"),
        (json!({"zone":"east","urban":true,"level":9}), "town"),
    ] {
        assert_eq!(
            serial::run(&p.plan, "quote", &input, &Index::new())
                .unwrap()
                .rule["fee"],
            rule
        )
    }
    replace(&mut files, FEE, "<text>\"west\"", "<text>\"east\"");
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.decision.overlap"
    );
}

#[test]
fn active_grant_cannot_be_bypassed_by_a_syntactically_valid_route() {
    let mut files = starter("documents").sources().clone();
    let name = "processes/approve_document.bpmn";
    let mut xml = String::from_utf8(files[name].clone()).unwrap();
    let start = xml.find("<serviceTask id=\"grant\"").unwrap();
    let end = xml[start..].find("</serviceTask>").unwrap() + start + "</serviceTask>".len();
    xml.replace_range(start..end, "");
    xml = xml
        .lines()
        .filter(|s| !s.contains("sourceRef=\"grant\""))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("targetRef=\"grant\"", "targetRef=\"notice\"");
    files.insert(name.into(), xml.into_bytes());
    assert_eq!(load_sources(files).unwrap_err()[0].field, "notice.access");
}

#[cfg(unix)]
#[test]
fn a_link_to_a_sibling_cannot_supply_a_contract() {
    let temp = tempfile::tempdir().unwrap();
    let inside = temp.path().join("inside");
    starter("permit").save_sources(&inside).unwrap();
    let file = inside.join(REGISTER);
    let outside = temp.path().join("export.json");
    std::fs::rename(&file, &outside).unwrap();
    std::os::unix::fs::symlink(outside, file).unwrap();
    assert!(load(inside).is_err());
}

#[test]
fn admission_rejects_duplicate_members_and_lossy_integers_before_identity() {
    let p = starter("quote");
    for bytes in [
        br#"{"level":3, "level":3}"#.as_slice(),
        br#"{"level":3.0}"#,
        br#"{"level":9007199254740993}"#,
        br#"{"level":null}"#,
        br#"{"level":"3"}"#,
    ] {
        assert!(p.plan.parse_input("quote", bytes).is_err())
    }
    assert_eq!(
        p.plan.parse_input("quote", br#"{"level":0}"#).unwrap(),
        json!({"level":0})
    );
}

#[test]
fn installation_binds_approved_exports_and_current_service_roles() {
    use registry_platform_config::service_roles::decode_service_roles;
    let original = starter("permit");
    let roles = decode_service_roles(
        "service.yaml",
        br#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  permit-worker:
    actorKind: service
    accessProfiles: {breg: [events], casework: [producer]}
"#,
    )
    .unwrap();
    let exports: Index<String> = original
        .plan
        .contracts
        .iter()
        .map(|(alias, c)| {
            (
                c.provider.clone(),
                original.plan.provider_digests[alias].clone(),
            )
        })
        .collect();
    original.plan.check_installation(&roles, &exports).unwrap();
    assert!(original
        .plan
        .check_installation(&Default::default(), &exports)
        .is_err());
    let mut revoked = roles.clone();
    revoked
        .get_mut("permit-worker")
        .unwrap()
        .access_profiles
        .remove("breg");
    assert!(original
        .plan
        .check_installation(&revoked, &exports)
        .is_err());
    let mut files = original.sources().clone();
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["enforcesExpiry"] = json!(true)
    });
    let changed = load_sources(files).unwrap();
    assert_ne!(original.digest().unwrap(), changed.digest().unwrap());
    assert!(changed.plan.check_installation(&roles, &exports).is_err());
}

#[test]
fn a_refused_start_names_a_declared_field_and_never_a_value() {
    let mut files = starter("quote").sources().clone();
    let request = files
        .keys()
        .find(|name| name.starts_with("contracts/requests/"))
        .unwrap()
        .clone();
    update(&mut files, &request, |schema| {
        schema["required"] = json!(["level"]);
    });
    let plan = load_sources(files).unwrap().plan;
    let named = |input: Value| plan.refused_input_field("quote", &input);
    assert_eq!(named(json!({"level":3})), None);
    for missing_or_wrong in [
        json!({}),
        json!({"level":"3"}),
        json!({"level":100}),
        json!({"level":null}),
        json!({"levle":3}),
    ] {
        assert_eq!(named(missing_or_wrong).as_deref(), Some("/level"));
    }
    assert_eq!(named(json!({"level":3,"other":4})).as_deref(), Some(""));
}

#[test]
fn a_role_for_one_of_two_registers_does_not_cover_the_other() {
    use registry_platform_config::service_roles::decode_service_roles;
    let directory = starter("directory-check");
    let checked = |worker: &str| {
        let roles = decode_service_roles(
            "service.yaml",
            format!(
                "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter-intake: {{actorKind: service, accessProfiles: {{flow: [intake]}}}}
  directory-worker: {{actorKind: service, accessProfiles: {{{worker}}}}}
"
            )
            .as_bytes(),
        )
        .unwrap();
        directory.plan.check_roles(&roles).is_ok()
    };
    assert!(checked("branches: [reader], counters: [reader]"));
    assert!(checked("breg: [reader]"));
    assert!(!checked("breg: [reader], counters: [reader]"));
}

#[test]
fn no_public_input_via_an_event_start_and_no_unlisted_machine_caller() {
    let p = starter("quote");
    assert!(p.plan.admits_machine_role("quote", "counter-intake"));
    assert!(!p.plan.admits_machine_role("quote", "person"));
    assert!(!starter("permit")
        .plan
        .admits_machine_role("permit_issue", "permit-worker"));
    let mut files = starter("notify").sources().clone();
    replace(
        &mut files,
        "flow.yaml",
        "    asService:",
        "    callers: {machine: {roles: [address-notifier]}}\n    asService:",
    );
    assert!(load_sources(files).is_err());
}

#[test]
fn decimal_and_full_i64_domains_are_exact_without_implicit_coercion() {
    use registry_flow_core::Field;
    let f: Field = serde_json::from_value(json!({"type":"decimal","scale":2})).unwrap();
    assert!(f.accepts(&json!("0.00")));
    for val in [
        json!("03.00"),
        json!("3.0"),
        json!("1e2"),
        json!(3.0),
        json!("+3.00"),
        json!(" 3.00"),
    ] {
        assert!(!f.accepts(&val))
    }
    let f:Field=serde_json::from_value(json!({"type":"integer","minimumText":i64::MIN.to_string(),"maximumText":i64::MAX.to_string()})).unwrap();
    for val in [0, 1, -1, i64::MIN, i64::MAX] {
        assert!(f.accepts(&json!(val.to_string())));
        assert!(!f.accepts(&json!(val)));
    }
    for val in ["-0", "+1", "01", "9223372036854775808"] {
        assert!(!f.accepts(&json!(val)))
    }
}

#[test]
fn metadata_and_review_trace_a_policy_or_recipient_change() {
    let before = starter("permit");
    let mut files = before.sources().clone();
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["recipient"] = json!("different-office")
    });
    let after = load_sources(files).unwrap();
    let review = serde_json::to_value(after.review(&before)).unwrap();
    let at = &review["changes"]["permit_issue.review"];
    assert_eq!(at["before"]["recipient"], "permits-office");
    assert_eq!(at["after"]["recipient"], "different-office");
    let objects = serde_json::to_value(after.objects()).unwrap();
    assert_eq!(
        objects["permit_issue.review"]["inputs"]["band"],
        json!({"from":"fee.band"})
    );
    assert!(objects["permit_issue.review"]["dependencies"]
        .as_array()
        .unwrap()
        .contains(&json!("permit_issue.fee")));
    assert!(objects["permit_issue.review"]["usedBy"]
        .as_array()
        .unwrap()
        .contains(&json!("permit_issue.issue")));
    let shared = starter("shared");
    let objects = serde_json::to_value(shared.objects()).unwrap();
    assert_eq!(
        objects["decision/fee_band"]["usedBy"],
        json!(["amendment.fee", "issuance.fee"])
    );
    assert_eq!(
        objects["decision/frozen_fee"]["usedBy"],
        json!(["exception.fee"])
    );
}

#[test]
fn replay_stops_at_each_wait_and_discloses_only_mapped_fields() {
    let p = starter("documents");
    let report = p.test();
    assert!(report.trace["examples/approved.json"]
        .contains(&"Event 5 advances the example clock by 90 seconds.".to_string()));
    let approved = serde_json::to_value(&report.examples["examples/approved.json"]).unwrap();
    assert_eq!(approved["disclosures"]["notice"]["recipient"], "counter");
    assert_eq!(
        approved["disclosures"]["notice"]["settings"]["evidence"],
        "delivered"
    );
    assert_eq!(
        approved["disclosures"]["notice"]["fields"],
        json!(["document", "to"])
    );
    assert_eq!(
        approved["disclosures"]["grant"]["settings"]["expiryHours"],
        "48"
    );
    let mut files = p.sources().clone();
    update(&mut files, "examples/approved.json", |v| {
        v["events"].as_array_mut().unwrap().swap(0, 1);
    });
    let r = load_sources(files).unwrap().test();
    assert!(!r.diagnostics.is_empty());
}

#[test]
fn shared_venue_limit_rejects_an_oversized_record_before_review() {
    let p = starter("permit");
    let e = &p.examples["examples/refused.json"];
    let mut replies = replies::replies(&p, "refused");
    replies.get_mut("read").unwrap()["venue"] = json!("v".repeat(81));
    let err = serial::run(&p.plan, "permit_issue", &e.input, &replies).unwrap_err();
    assert_eq!(err.field, "read.venue");
}

#[test]
fn next_call_exposes_only_installed_settings_and_business_arguments() {
    let p = starter("permit");
    let e = &p.examples["examples/refused.json"];
    let mut replies = replies::replies(&p, "refused");
    replies.remove("review");
    let mut call = serial::run(&p.plan, "permit_issue", &e.input, &replies)
        .unwrap()
        .next
        .unwrap();
    let business = p.plan.invocation("permit_issue", &call).unwrap();
    assert_eq!(
        business,
        json!({"step":"review","operation":"offices.review","policy":"street_event","version":"1","office":"permits","values":{"subject":"fixture:application-17-v2","venue":"East Hall","day":"2027-05-04","band":"higher"}})
    );
    assert_ne!(call.initiator, None);
    call.policy = Some("other".to_string());
    assert!(p.plan.invocation("permit_issue", &call).is_err());
    let quote = starter("quote");
    quote
        .plan
        .validate_admission("quote", "counter-intake", &json!({"level":0}))
        .unwrap();
    assert!(quote
        .plan
        .validate_admission("quote", "counter-intake", &json!({"level":null}))
        .is_err());
    assert!(quote
        .plan
        .validate_admission("quote", "bad-role", &json!({}))
        .is_err());
    assert!(p
        .plan
        .validate_admission("permit_issue", "permit-worker", &e.input)
        .is_err());
}

fn timed_fixture() -> Index<Vec<u8>> {
    starter("permit-timed").sources().clone()
}

#[test]
fn simulated_timer_requires_a_terminal_result_even_after_the_clock_crosses_the_deadline() {
    let p = load_sources(timed_fixture()).unwrap();
    let result = p.test();
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let expired = &result.examples["examples/expired.json"];
    assert_eq!(expired.end.as_deref(), Some("timed_out"));
    assert!(result.trace["examples/expired.json"]
        .iter()
        .any(|line| line.contains("advances the example clock by 2592000 seconds")));
    let e = &p.examples["examples/expired.json"];
    let mut waiting = replies::replies(&p, "expired");
    waiting.remove("review");
    let replay = serial::run(&p.plan, &e.process, &e.input, &waiting).unwrap();
    assert_eq!(replay.next.unwrap().step, "review");
    assert!(replay.end.is_none());
}

#[test]
fn boundary_durations_are_positive_elapsed_time_not_calendar_periods() {
    let initial = timed_fixture();
    for (duration, seconds) in [
        ("P1D", 86400),
        ("PT1S", 1),
        ("P2DT10H45M30S", 211530),
        ("PT90M", 5400),
        ("P365D", 31536000),
    ] {
        let mut files = initial.clone();
        replace(
            &mut files,
            PERMIT,
            "<timeDuration>P30D",
            &format!(r#"<timeDuration xsi:type="bpmn:tFormalExpression">{duration}"#),
        );
        replace(&mut files, PERMIT, r#" cancelActivity="true""#, "");
        let p = load_sources(files).unwrap();
        assert_eq!(
            p.plan.processes["permit_issue"].timers["review"].seconds,
            seconds
        );
    }
    for duration in [
        "P1M",
        "P1Y",
        "P1W",
        "P366D",
        "PT0S",
        "P0D",
        "P1DT",
        "PT",
        "PT1S1M",
        "PT1M2M",
        "PT1.0S",
        "-PT1S",
        "PT1H2",
        "PT18446744073709551615H",
    ] {
        let mut files = initial.clone();
        replace(&mut files, PERMIT, "P30D", duration);
        let d = load_sources(files).unwrap_err().remove(0);
        assert_eq!(d.code, "flow.timer.duration", "{duration}");
        assert_eq!(d.object_id, "limit");
    }
}

#[test]
fn unsupported_xml_and_bad_native_mappings_identify_the_element_and_consumers() {
    for (before, after, object) in [
        ("<flow:event", "<flow:secret/><flow:event", "start"),
        ("from=\"fee.band\"", "value=\"higher\"", "review"),
        (
            "<conditionExpression xsi:type=",
            "<conditionExpression language=\"custom\" xsi:type=",
            "s3",
        ),
    ] {
        let mut files = starter("permit").sources().clone();
        replace(&mut files, PERMIT, before, after);
        let source = std::str::from_utf8(&files[PERMIT]).unwrap();
        let wanted = source
            .lines()
            .position(|line| line.contains(after))
            .unwrap()
            + 1;
        let d = load_sources(files).unwrap_err().remove(0);
        assert_eq!(d.file, PERMIT);
        assert_eq!(d.object_id, object);
        assert_eq!(d.source.as_ref().unwrap().line, Some(wanted));
        assert!(d.source.as_ref().unwrap().column.unwrap() > 0);
        assert!(d.examples.contains(&"examples/refused.json".to_string()));
    }
}

#[test]
fn dmn_native_description_and_layout_do_not_change_evaluation() {
    let mut files = starter("permit").sources().clone();
    replace(
        &mut files,
        FEE,
        r#"<rule id="standard">"#,
        r#"<rule id="standard"><description>Standard rate</description>"#,
    );
    replace(
        &mut files,
        PERMIT,
        "</definitions>",
        r#"
<bpmndi:BPMNDiagram xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" id="Diagram_1">
<bpmndi:BPMNPlane id="Plane_1" bpmnElement="permit_issue">
<bpmndi:BPMNShape id="s_start" bpmnElement="start"><dc:Bounds x="0" y="0" width="36" height="36"/></bpmndi:BPMNShape>
<bpmndi:BPMNShape id="s_read" bpmnElement="read"><dc:Bounds x="100" y="0" width="100" height="80"/></bpmndi:BPMNShape>
<bpmndi:BPMNEdge id="edge_first" bpmnElement="s0" sourceElement="s_start" targetElement="s_read">
<di:waypoint x="36" y="18"/><di:waypoint x="100" y="40"/>
</bpmndi:BPMNEdge>
</bpmndi:BPMNPlane>
</bpmndi:BPMNDiagram>
</definitions>"#,
    );
    let p = load_sources(files.clone()).unwrap();
    assert!(p.test().diagnostics.is_empty());
    assert_eq!(
        p.plan.decisions["fee_band"].rules.last().unwrap().label,
        "Standard rate"
    );
    for (before, after) in [
        ("targetElement=\"s_read\"", "targetElement=\"s_start\""),
        ("sourceElement=\"s_start\"", "sourceElement=\"unknown\""),
        ("width=\"36\"", "width=\"-1\""),
        ("bpmnElement=\"read\"", "bpmnElement=\"s0\""),
        ("bpmnElement=\"s0\"", "bpmnElement=\"s1\""),
        ("<di:waypoint x=\"36\" y=\"18\"/>", ""),
    ] {
        let mut invalid = files.clone();
        replace(&mut invalid, PERMIT, before, after);
        assert!(load_sources(invalid).is_err(), "{after}");
    }
}

#[test]
fn unused_provider_options_cannot_smuggle_destinations_or_credentials() {
    for (name, value) in [
        ("url", "https://example.test/"),
        ("token", "fixture"),
        ("headers", "x"),
        ("policy", "https://example.test/"),
        ("step", "other"),
    ] {
        let mut files = starter("permit").sources().clone();
        update(&mut files, OFFICES, |v| {
            let mut hidden = v["operations"]["review"][0].clone();
            hidden["settings"][name] = json!(value);
            v["operations"]["review"]
                .as_array_mut()
                .unwrap()
                .push(hidden);
        });
        assert!(load_sources(files).is_err(), "{name}");
    }
    let mut files = starter("documents").sources().clone();
    update(
        &mut files,
        "contracts/providers/messaging.counter.json",
        |v| v["operations"]["send"][0]["outputs"]["status"]["codes"] = json!(["accepted"]),
    );
    assert!(load_sources(files).is_err());
}

#[test]
fn optional_verified_actor_or_proposed_origin_never_counts_as_confirmed_evidence() {
    let mut files = starter("permit").sources().clone();
    update(&mut files, REGISTER, |v| {
        v["operations"]["read"][0]["outputs"]["initiator"]["optional"] = json!(true)
    });
    assert_eq!(
        load_sources(files).unwrap_err()[0].field,
        "review.initiator"
    );
    let mut files = starter("permit").sources().clone();
    update(&mut files, REGISTER, |v| {
        v["operations"]["read"][0]["outputs"]["socialLevel"]["basis"] = json!("proposed")
    });
    assert_eq!(load_sources(files).unwrap_err()[0].field, "fee.level");
    let mut files = starter("notify").sources().clone();
    update(
        &mut files,
        "contracts/providers/partner.local_office.json",
        |v| v["operations"]["notify"][0]["inputs"]["record"]["basis"] = json!("confirmed"),
    );
    update(&mut files, "contracts/providers/breg.residents.json", |v| {
        v["events"]["address_changed"]["fields"]["recordRef"]["basis"] = json!("derived")
    });
    assert_eq!(load_sources(files).unwrap_err()[0].field, "send.record");
}

#[test]
fn a_new_result_identifies_the_gateway_and_each_consumer_even_before_examples_can_run() {
    let mut files = starter("permit").sources().clone();
    replace(
        &mut files,
        FEE,
        "\"lower\",\"higher\"",
        "\"lower\",\"middle\",\"higher\"",
    );
    replace(&mut files, FEE, "[3..5]", "[3..4]");
    replace(
        &mut files,
        FEE,
        "</decisionTable>",
        r#"<rule id="middle"><inputEntry><text>5</text></inputEntry><outputEntry><text>"middle"</text></outputEntry></rule></decisionTable>"#,
    );
    let diagnostics = json!(load_sources(files).unwrap_err());
    let d = &diagnostics[0];
    assert_eq!(d["objectId"], "rate");
    for id in [
        "permit_issue.rate",
        "permit_issue.review",
        "permit_issue.issue",
    ] {
        assert!(
            d["affected"]
                .as_array()
                .is_some_and(|ids| ids.contains(&json!(id))),
            "{id}"
        );
    }
}

#[test]
fn complete_request_and_event_identity_can_be_pinned_independently_of_the_alias() {
    let mut files = starter("permit").sources().clone();
    update(&mut files, REGISTER, |v| {
        let e = v["events"]["application_submitted"].clone();
        v["events"]["draft_saved"] = e;
        for key in ["recordId", "revision"] {
            v["operations"]["read"][0]["origins"][key]["trigger"] =
                json!({"provider":"breg.events","version":"1","event":"application_submitted"});
        }
    });
    let pinned = load_sources(files.clone()).unwrap();
    assert!(pinned.test().diagnostics.is_empty());
    replace(
        &mut files,
        PERMIT,
        "register.application_submitted",
        "register.draft_saved",
    );
    assert_eq!(load_sources(files).unwrap_err()[0].field, "read.recordId");
    let mut files = starter("documents").sources().clone();
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["origins"]["subject"]["trigger"] =
            json!({"provider":"service.counter","version":"1","request":"submission"});
    });
    assert!(load_sources(files.clone()).is_ok());
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["origins"]["subject"]["trigger"]["provider"] =
            json!("service.other");
    });
    assert_eq!(load_sources(files).unwrap_err()[0].field, "review.subject");
}

#[test]
fn product_identity_facts_control_service_clients_profiles_and_scope() {
    use registry_platform_config::{
        identity_facts::{Admission, IdentityFacts},
        service_roles::decode_service_roles,
    };
    let p = starter("permit");
    let roles = decode_service_roles(
        "service.yaml",
        br#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  permit-worker:
    actorKind: service
    accessProfiles: {breg: [permit_review, permit_issuer], casework: [producer]}
"#,
    )
    .unwrap();
    let mut facts = Index::new();
    for (provider, product, profiles) in [
        (
            "breg.events",
            "breg",
            vec!["permit_review", "permit_issuer"],
        ),
        ("casework.municipal", "casework", vec!["producer"]),
    ] {
        let mut f = IdentityFacts::new(
            product,
            "https://identity.example.test",
            "urn:example:municipal",
            Admission::Clients(vec!["permit-worker".into()]),
        );
        for profile in profiles {
            f.access_profiles.push(serde_json::from_value(json!({"id":profile,"scopes":[format!("{product}:{profile}")],"actorKind":"service"})).unwrap());
        }
        facts.insert(provider.to_string(), f);
    }
    let derive = |client: &str, facts: &Index<IdentityFacts>| {
        p.plan
            .service_authority("permit_issue", &roles, client, &Index::new(), facts)
    };
    let authorized = derive("permit-worker", &facts).unwrap();
    assert_eq!(
        authorized.products["casework"].scopes,
        ["casework:producer"]
    );
    assert!(derive("other", &facts).is_err());
    let mut changed = facts.clone();
    changed
        .get_mut("breg.events")
        .unwrap()
        .access_profiles
        .pop();
    assert!(derive("permit-worker", &changed).is_err());
    let other = facts.remove("breg.events").unwrap();
    facts.insert("breg.other".to_string(), other);
    assert!(derive("permit-worker", &facts).is_err());
}

#[test]
fn expectations_protect_independent_receipts_and_recipient_settings() {
    let source = starter("documents");
    let file = "examples/approved.json";
    let p = source.test();
    let mut files = source.sources().clone();
    update(&mut files, file, |v| {
        v["expect"]["disclosures"] = json!(p.examples[file].disclosures);
        v["expect"]["values"] =
            json!({"review.receipt":"fixture:approval-1","notice.message":"fixture:sms-1"});
    });
    let checked = load_sources(files.clone()).unwrap();
    let simulation = checked.test();
    assert!(
        simulation.diagnostics.is_empty(),
        "{:?}",
        simulation.diagnostics
    );
    assert_eq!(
        simulation.examples[file].values["notice.message"],
        "fixture:sms-1"
    );
    let mut changed = files.clone();
    update(
        &mut changed,
        "contracts/providers/messaging.counter.json",
        |v| v["operations"]["send"][0]["recipient"] = json!("another"),
    );
    let simulated = load_sources(changed).unwrap().test();
    assert!(simulated
        .diagnostics
        .iter()
        .any(|d| d.field == "notice.recipient"));
    update(&mut files, file, |v| {
        v["expect"]["values"]["notice.message"] = json!("fixture:other")
    });
    let changed = load_sources(files).unwrap();
    let bad = changed.test();
    assert!(bad.diagnostics.iter().any(|d| d.field == "notice.message"));
    assert!(!serde_json::to_string(&bad.diagnostics)
        .unwrap()
        .contains("fixture:"));
    let review = json!(changed.review(&checked));
    assert_ne!(
        review["expectations"][file]["before"],
        review["expectations"][file]["after"]
    );
}

#[test]
fn type_edit_with_stale_integer_bounds_still_locates_the_mapping() {
    let mut files = starter("permit").sources().clone();
    update(&mut files, REGISTER, |v| {
        v["operations"]["read"][0]["outputs"]["socialLevel"]["type"] = json!("string")
    });
    let ds = load_sources(files).unwrap_err();
    assert!(ds
        .iter()
        .any(|d| d.file == PERMIT && d.field == "fee.level"));
    assert!(ds.iter().any(|d| d.file == REGISTER));
}

#[test]
fn inspection_shows_actual_prerequisite_edges_and_the_finite_default_cases() {
    let objects = starter("documents").objects();
    assert_eq!(
        objects["approve_document.notice"]["evidenceSources"],
        json!(["grant.grant"])
    );
    assert!(objects["approve_document.grant"]["usedBy"]
        .as_array()
        .unwrap()
        .contains(&json!("approve_document.notice")));
    let mut files = starter("permit").sources().clone();
    replace(
        &mut files,
        PERMIT,
        r#"id="result" gatewayDirection"#,
        r#"id="result" default="changed_while_waiting" gatewayDirection"#,
    );
    replace(
        &mut files,
        PERMIT,
        r#"<conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "superseded"</conditionExpression>"#,
        "",
    );
    let p = load_sources(files).unwrap();
    let exits = &p.objects()["permit_issue.result"]["exits"];
    assert_eq!(
        exits["changed_while_waiting"]["covers"],
        json!(["superseded"])
    );
    assert!(p.test().diagnostics.is_empty());
    let e = &p.examples["examples/refused.json"];
    let unknown = Index::from([("read".to_owned(), json!({"status":"other"}))]);
    assert!(serial::run(&p.plan, &e.process, &e.input, &unknown).is_err());
}

#[test]
fn office_contract_checks_the_bound_subject_and_the_complete_answer() {
    let p = starter("office");
    let ask = &p.plan.contracts["offices"].operations["ask"][0];
    assert_eq!(ask.settings["policy"], "fire_safety");
    assert_eq!(ask.settings["version"], "1");
    let sample = &p.examples["examples/answered.json"];
    let replay = |response: Value| {
        serial::run(
            &p.plan,
            "inspection",
            &sample.input,
            &Index::from([("fire".into(), response)]),
        )
    };
    let mut answer = replies::replies(&p, "answered")["fire"].clone();
    assert_eq!(answer["subject"], sample.input["subject"]);
    for conditions in [String::new(), "水".repeat(200)] {
        answer["conditions"] = json!(conditions);
        let result = replay(answer.clone()).unwrap();
        assert_eq!(result.end.as_deref(), Some("clear"));
        assert_eq!(result.calls[0].values, sample.input);
    }
    for (key, bad) in [
        ("subject", json!("fixture:unrelated")),
        ("conditions", json!("a".repeat(201))),
        ("capacity", json!(10001)),
        ("capacity", json!(-1)),
        ("access", json!("approved")),
        ("status", json!("unable")),
        ("receipt", json!("fixture:approval")),
    ] {
        let mut response = answer.clone();
        response[key] = bad;
        assert!(replay(response).is_err(), "{key}");
    }
    let mut unable = replies::replies(&p, "unable")["fire"].clone();
    assert_eq!(
        replay(unable.clone()).unwrap().end.as_deref(),
        Some("unavailable")
    );
    unable["subject"] = json!("fixture:other");
    assert!(replay(unable).is_err());
    let mut input = sample.input.clone();
    input["venue"] = json!("水".repeat(81));
    assert!(serial::run(
        &p.plan,
        "inspection",
        &input,
        &replies::replies(&p, "answered")
    )
    .is_err());
    let mut input = sample.input.clone();
    input["attendance"] = json!(500);
    assert!(serial::run(
        &p.plan,
        "inspection",
        &input,
        &replies::replies(&p, "answered")
    )
    .is_err());
}

#[test]
fn catalogue_rejects_unconfirmed_office_facts_and_approval_outcomes() {
    for patch in [
        json!({"basis":"derived"}),
        json!({"basis":"proposed"}),
        json!({"on":[]}),
        json!({"on":["answered","unable"]}),
        json!({"codes":["answered","unable","approved"]}),
    ] {
        let mut files = starter("office").sources().clone();
        update(&mut files, OFFICES, |v| {
            let outputs = &mut v["operations"]["ask"][0]["outputs"];
            let field = if patch.get("codes").is_some() {
                "status"
            } else {
                "capacity"
            };
            outputs[field]
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
        });
        if patch.get("on").is_some() {
            // The office owns the projection. Requiring an answer on the
            // unable path must fail against the actual reply on that path.
            let p = load_sources(files).unwrap();
            assert!(p
                .test()
                .diagnostics
                .iter()
                .any(|d| d.file == "examples/unable.json"));
        } else {
            assert!(load_sources(files).is_err());
        }
    }
}

#[test]
fn receipt_sources_follow_selected_office_fields_and_ignore_a_later_answer() {
    let mut files = starter("permit").sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    replace(&mut files, "flow.yaml", "permit_issue:", "request:");
    let flow = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow");
    files.get_mut("flow.yaml").unwrap().extend_from_slice(b"\nscripts: {capacity: {runtime: rhai, file: scripts/capacity.rhai, inputs: {attendance: {type: integer, minimum: 1, maximum: 10000, basis: confirmed}, capacity: {type: integer, minimum: 0, maximum: 10000, basis: confirmed}}, outputs: {status: {type: code, codes: [safe, exceeded]}}}}\n");
    files.insert(
        "scripts/capacity.rhai".into(),
        std::fs::read(flow.join("examples/permit-resources/scripts/capacity.rhai")).unwrap(),
    );
    for (name, path) in [
        (PERMIT, flow.join("integration/offices.bpmn")),
        (
            REGISTER,
            flow.join("examples/permit-resources").join(REGISTER),
        ),
        (
            OFFICES,
            flow.join("examples/permit-resources").join(OFFICES),
        ),
    ] {
        files.insert(name.into(), std::fs::read(path).unwrap());
    }
    let project = load_sources(files.clone()).unwrap();
    let process = &project.plan.processes["request"];
    let sources = |id| {
        process
            .receipt_sources(id)
            .unwrap()
            .into_keys()
            .collect::<Vec<_>>()
    };
    assert_eq!(sources("second"), ["read"]);
    assert_eq!(sources("review"), ["fire", "places", "read"]);
    assert_eq!(sources("issue"), ["fire", "places", "read", "review"]);
    assert_eq!(
        process.steps["review"].evidence_sources(),
        ["places.site", "fire.access"]
    );
    for (source, code) in [
        (
            r#"<flow:input name="capacity" from="second.capacity"/>"#,
            "flow.mapping.origin",
        ),
        ("", "flow.mapping.invalid"),
    ] {
        let mut wrong = files.clone();
        replace(
            &mut wrong,
            PERMIT,
            r#"<flow:input name="capacity" from="fire.capacity"/>"#,
            source,
        );
        assert_eq!(load_sources(wrong).unwrap_err()[0].code, code);
    }
}

#[test]
fn evidence_is_owner_confirmed_and_exact_on_every_incoming_route() {
    const RENDER: &str = "contracts/providers/render.certificates.json";
    let mut files = starter("documents").sources().clone();
    update(&mut files, RENDER, |v| {
        let proof = &mut v["operations"]["render"][0]["requires"][0];
        proof["field"] = json!("status");
        proof["code"] = json!("approved");
    });
    let p = load_sources(files.clone()).unwrap();
    assert_eq!(
        p.objects()["approve_document.make"]["evidenceSources"],
        json!(["review.status"])
    );
    assert_eq!(
        p.plan.processes["approve_document"].steps["make"].evidence_sources(),
        ["review.status"]
    );
    let run = p.test();
    assert!(run.diagnostics.is_empty());
    // The active grant is a prerequisite, never a message input.
    let sources = p.plan.processes["approve_document"]
        .receipt_sources("notice")
        .unwrap();
    assert_eq!(
        sources.into_keys().collect::<Vec<_>>(),
        ["grant", "make", "review", "store"]
    );
    for response in run.examples.values() {
        for call in response.calls.iter().filter(|call| call.step == "make") {
            assert!(call.values.get("status").is_none());
        }
    }
    update(&mut files, RENDER, |v| {
        v["operations"]["render"][0]["requires"][0]["code"] = json!("rejected")
    });
    assert_eq!(load_sources(files).unwrap_err()[0].field, "make.reviewed");
    let mut files = starter("documents").sources().clone();
    update(
        &mut files,
        "contracts/providers/documents.municipal.json",
        |v| {
            let outputs =
                &starter("documents").plan.contracts["store"].operations["grant"][0].outputs;
            v["operations"]["grant"][0]["outputs"] = json!(outputs);
            v["operations"]["grant"][0]["outputs"]["grant"]["basis"] = json!("derived");
        },
    );
    let error = load_sources(files).unwrap_err().remove(0);
    assert_eq!(error.code, "flow.operation.delivery");
}

#[test]
fn standalone_export_import_checks_original_bytes_identity_and_unused_choices() {
    use registry_flow_core::verify_provider;
    use registry_platform_config::sha256_uri;
    let office = starter("office");
    let bytes = &office.sources()[OFFICES];
    let digest = sha256_uri(bytes);
    let owner = "casework.municipal";
    let imported = verify_provider(bytes, owner, &digest).unwrap();
    assert_eq!(imported.provider, owner);
    assert!(verify_provider(bytes, "casework.other", &digest).is_err());
    let mut changed = bytes.clone();
    changed.push(b' ');
    assert!(verify_provider(&changed, owner, &digest).is_err());
    let mut files = office.sources().clone();
    update(&mut files, OFFICES, |v| {
        let mut hidden = v["operations"]["ask"][0].clone();
        hidden["outputs"]["capacity"]["basis"] = json!("proposed");
        v["operations"]["alternative"] = json!([hidden]);
    });
    let bad = &files[OFFICES];
    assert!(verify_provider(bad, owner, &sha256_uri(bad)).is_err());
    let mut files = office.sources().clone();
    update(&mut files, OFFICES, |v| {
        let ask = &mut v["operations"]["ask"][0];
        ask["initiator"] = ask["origins"]["subject"].clone();
        ask["correlates"] = json!({});
    });
    let bad = &files[OFFICES];
    assert!(verify_provider(bad, owner, &sha256_uri(bad)).is_err());
}

#[test]
fn a_provider_can_restrict_elapsed_time_to_a_finite_set() {
    let mut files = timed_fixture();
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["permittedDeadlineSeconds"] = json!([172800, 259200, 345600])
    });
    for (duration, seconds) in [("P2D", 172800), ("PT72H", 259200), ("P4D", 345600)] {
        let mut allowed = files.clone();
        replace(&mut allowed, PERMIT, "P30D", duration);
        let p = load_sources(allowed).unwrap();
        assert_eq!(
            p.plan.processes["permit_issue"].timers["review"].seconds,
            seconds
        );
    }
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.timer.selection"
    );
    for choices in [json!([]), json!([0]), json!([31536001]), json!([1, 1])] {
        let mut invalid = timed_fixture();
        update(&mut invalid, OFFICES, |v| {
            v["operations"]["review"][0]["permittedDeadlineSeconds"] = choices
        });
        assert!(load_sources(invalid).is_err());
    }
    let mut untimed = starter("permit").sources().clone();
    update(&mut untimed, OFFICES, |v| {
        v["operations"]["review"][0]["permittedDeadlineSeconds"] = json!([259200])
    });
    assert!(load_sources(untimed).is_err());
}

#[test]
fn required_deadlines_cannot_be_removed_or_simulated_by_an_untimed_operation() {
    let mut files = starter("permit").sources().clone();
    update(&mut files, OFFICES, |v| {
        v["operations"]["review"][0]["deadlineRequired"] = json!(true);
    });
    assert_eq!(
        load_sources(files.clone()).unwrap_err()[0].code,
        "flow.operation.unavailable"
    );
    let mut timed = timed_fixture();
    update(&mut timed, OFFICES, |v| {
        v["operations"]["review"][0]["deadlineRequired"] = json!(true);
    });
    assert!(load_sources(timed.clone())
        .unwrap()
        .test()
        .diagnostics
        .is_empty());
    files.insert(OFFICES.to_string(), timed[OFFICES].clone());
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.timer.required"
    );
}

#[test]
fn an_alternative_render_binding_is_an_exact_tuple() {
    const RENDER: &str = "contracts/providers/render.certificates.json";
    const STORE: &str = "contracts/providers/documents.municipal.json";
    const PROCESS: &str = "processes/approve_document.bpmn";
    let mut files = starter("documents").sources().clone();
    let other = json!({"locale":"en","version":"3","documentType":"summary"});
    update(&mut files, RENDER, |v| {
        let choices = v["operations"]["render"].as_array_mut().unwrap();
        let mut alternate = choices[0].clone();
        alternate["settings"] = other.clone();
        choices.push(alternate.clone());
        alternate["settings"]["documentType"] = json!("certificate");
        choices.push(alternate);
    });
    update(&mut files, STORE, |v| {
        let origins = v["operations"]["reserve_and_upload"][0]["origins"]
            .as_object_mut()
            .unwrap();
        origins.get_mut("content").unwrap()["alternativeSettings"] = json!([other]);
    });
    assert!(load_sources(files.clone()).is_ok());
    for invalid in [
        json!([]),
        json!([{"version":"3"}]),
        json!([other, other]),
        json!([{"locale":"en","version":"2","documentType":"certificate"}]),
    ] {
        let mut bad = files.clone();
        update(&mut bad, STORE, |v| {
            v["operations"]["reserve_and_upload"][0]["origins"]["content"]["alternativeSettings"] =
                invalid;
        });
        assert!(load_sources(bad).is_err());
    }
    replace(
        &mut files,
        PROCESS,
        r#"version="2" documentType="certificate""#,
        r#"version="3" documentType="summary""#,
    );
    let p = load_sources(files.clone()).unwrap();
    assert_eq!(
        p.objects()["approve_document.store"]["eligibleInputs"]["content"],
        json!(["make.content"])
    );
    replace(
        &mut files,
        PROCESS,
        r#"documentType="summary""#,
        r#"documentType="certificate""#,
    );
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.mapping.origin"
    );
}

#[test]
fn installer_uses_the_declared_version_to_require_settlement_on_every_variant() {
    use registry_flow_core::verify_provider;
    use registry_platform_config::sha256_uri;
    let source = starter("renewal");
    let owner = "casework.licensing";
    let check = |doc: &Value| {
        let bytes = serde_json::to_vec(doc).unwrap();
        verify_provider(&bytes, owner, &sha256_uri(&bytes))
    };
    let mut doc: Value =
        serde_json::from_slice(&source.sources()["contracts/providers/casework.licensing.json"])
            .unwrap();
    let legacy = json!("id.registrystack.org/formats/flow/provider/v1alpha1");
    assert!(check(&doc).is_ok());
    doc["operations"]["review"][0]["recovery"]
        .as_object_mut()
        .unwrap()
        .remove("settlement");
    assert!(check(&doc).is_err());
    let recovery = &mut doc["operations"]["review"][0]["recovery"];
    recovery["settlement"] = json!("by-key");
    recovery["reconciliationIntervalSeconds"] = json!(30);
    let imported = check(&doc).expect("a bound v2 export is usable without a project");
    assert!(imported.operations["review"][0]
        .recovery
        .settlement
        .is_some());
    let mut changed = doc.clone();
    changed["operations"]["review"][0]["recovery"]["reconciliationIntervalSeconds"] = json!(0);
    assert!(check(&changed).is_err());
    changed = doc.clone();
    changed["operations"]["review"][0]["recovery"]["settlement"] = json!("by-key-if-possible");
    assert!(check(&changed).is_err());
    doc["apiVersion"] = legacy;
    doc["capabilityVersion"] = json!(2);
    assert!(check(&doc).is_err());
}

#[test]
fn import_rejects_null_settlement_fields() {
    use registry_flow_core::verify_provider;
    use registry_platform_config::sha256_uri;
    let source = starter("renewal");
    let original = &source.sources()["contracts/providers/casework.licensing.json"];
    for field in ["settlement", "reconciliationIntervalSeconds"] {
        let mut doc: Value = serde_json::from_slice(original).unwrap();
        doc["operations"]["review"][0]["recovery"][field] = Value::Null;
        let bytes = serde_json::to_vec(&doc).unwrap();
        assert!(
            verify_provider(&bytes, "casework.licensing", &sha256_uri(&bytes)).is_err(),
            "{field}"
        );
    }
}

/// The quote starter with this text in place of its callers line.
fn quote_with(callers: &str) -> Result<Project, registry_flow_core::Errors> {
    let mut files = starter("quote").sources().clone();
    replace(
        &mut files,
        "flow.yaml",
        "    callers: {machine: {roles: [counter-intake]}}\n",
        callers,
    );
    load_sources(files)
}

/// The code, the place and the words of the only finding.
fn refusal(result: Result<Project, registry_flow_core::Errors>) -> (String, String, String) {
    let errors = result.expect_err("a refused start");
    assert_eq!(errors.len(), 1, "{errors:?}");
    let d = &errors[0];
    let source = d.source.as_ref().unwrap();
    assert_eq!(source.file, "flow.yaml");
    assert!(source.line.is_some(), "{d:?}");
    (
        d.code.clone(),
        d.path.clone(),
        format!("{} {}", d.message, d.suggested_action),
    )
}

#[test]
fn a_flow_without_callers_says_nobody_may_start_it() {
    for callers in ["", "    callers: {}\n"] {
        let (code, path, text) = refusal(quote_with(callers));
        assert_eq!(code, "flow.callers.missing");
        assert_eq!(path, "/processes/quote");
        assert_eq!(
            text,
            "Nobody may start this flow. Add callers with page, machine or schedule, or start the diagram with an event."
        );
    }
}

#[test]
fn an_empty_list_of_roles_is_refused_and_never_means_everybody() {
    for (callers, path) in [
        ("{page: {roles: []}}", "/processes/quote/callers/page/roles"),
        (
            "{machine: {roles: []}}",
            "/processes/quote/callers/machine/roles",
        ),
        (
            "{page: {}, machine: {roles: []}}",
            "/processes/quote/callers/machine/roles",
        ),
    ] {
        let (code, at, text) = refusal(quote_with(&format!("    callers: {callers}\n")));
        assert_eq!(
            (code.as_str(), at.as_str()),
            ("flow.callers.roles-empty", path)
        );
        assert!(
            text.starts_with("The list of roles is empty. Name a role"),
            "{text}"
        );
        // Nobody signs in for a system, so a page is no advice for it.
        assert_eq!(text.contains("page: {}"), path.contains("page"), "{text}");
    }
    // A key without a value is a slip, and it must not open the flow.
    for callers in [
        "    callers:\n      page:\n",
        "    callers:\n      page:\n        roles:\n",
        "    callers:\n      page:\n      machine: {roles: [counter-intake]}\n",
    ] {
        assert_eq!(refusal(quote_with(callers)).0, "config.null-value");
    }
}

#[test]
fn an_event_in_the_diagram_is_the_only_start_of_its_flow() {
    for callers in [
        "{page: {}}",
        "{page: {roles: [officer]}}",
        "{machine: {roles: [address-notifier]}}",
    ] {
        let mut files = starter("notify").sources().clone();
        replace(
            &mut files,
            "flow.yaml",
            "    asService:",
            &format!("    callers: {callers}\n    asService:"),
        );
        let (code, path, text) = refusal(load_sources(files));
        assert_eq!(code, "flow.callers.not-alone");
        assert_eq!(path, "/processes/notify/callers");
        assert_eq!(
            text,
            "A schedule cannot stand with another caller, and a flow that an event starts has none. Use a second flow."
        );
    }
    // The diagram names the event, so flow.yaml has no word for it.
    let error = refusal(quote_with("    callers: {event: register.changed}\n"));
    assert_eq!(error.0, "config.unknown-key");
}

#[test]
fn a_role_must_exist_in_the_service_and_fit_its_caller() {
    use registry_platform_config::service_roles::decode_service_roles;
    let roles = decode_service_roles(
        "service.yaml",
        br#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  officer: {actorKind: human, accessProfiles: {casework: [officer]}}
  helper: {actorKind: agent, accessProfiles: {casework: [officer]}}
  tax-office: {actorKind: service, accessProfiles: {flow: [intake]}}
"#,
    )
    .unwrap();
    let checked = |callers: &str| {
        quote_with(&format!("    callers: {callers}\n"))
            .unwrap()
            .plan
            .check_roles(&roles)
    };
    for callers in [
        "{page: {}}",
        "{page: {roles: [officer]}}",
        "{machine: {roles: [tax-office]}}",
        "{page: {roles: [officer]}, machine: {roles: [tax-office]}}",
    ] {
        checked(callers).unwrap_or_else(|e| panic!("{callers} {e:?}"));
    }
    for (callers, code, path, text) in [
        (
            "{page: {roles: [officer, oficer]}}",
            "flow.callers.role-unknown",
            "/processes/quote/callers/page/roles/1",
            "service.yaml has no role oficer. Add it there or correct the name.",
        ),
        (
            "{machine: {roles: [taxes]}}",
            "flow.callers.role-unknown",
            "/processes/quote/callers/machine/roles/0",
            "service.yaml has no role taxes. Add it there or correct the name.",
        ),
        (
            "{page: {roles: [tax-office]}}",
            "flow.callers.role-kind",
            "/processes/quote/callers/page/roles/0",
            "The role tax-office has the wrong kind. Use a human role under page and a service role under machine.",
        ),
        (
            "{page: {roles: [helper]}}",
            "flow.callers.role-kind",
            "/processes/quote/callers/page/roles/0",
            "The role helper has the wrong kind. Use a human role under page and a service role under machine.",
        ),
        (
            "{page: {}, machine: {roles: [officer]}}",
            "flow.callers.role-kind",
            "/processes/quote/callers/machine/roles/0",
            "The role officer has the wrong kind. Use a human role under page and a service role under machine.",
        ),
    ] {
        let d = checked(callers).expect_err(callers);
        assert_eq!((d.code.as_str(), d.path.as_str()), (code, path));
        assert_eq!(format!("{} {}", d.message, d.suggested_action), text);
        assert_eq!(d.file, "flow.yaml");
    }
}

#[test]
fn a_page_role_never_admits_a_system() {
    let plan = quote_with("    callers: {page: {roles: [counter-intake]}}\n")
        .unwrap()
        .plan;
    assert!(!plan.admits_machine_role("quote", "counter-intake"));
    assert!(plan
        .validate_admission("quote", "counter-intake", &json!({"level":0}))
        .is_err());
    let open = quote_with("    callers: {page: {}}\n").unwrap().plan;
    assert!(!open.admits_machine_role("quote", "counter-intake"));
}

#[test]
fn one_sentence_names_everything_that_can_start_a_flow() {
    let sentence = |callers: &str| {
        quote_with(&format!("    callers: {callers}\n"))
            .unwrap()
            .plan
            .start_sentence("quote")
    };
    for (callers, text) in [
        (
            "{page: {}}",
            r#""quote" can be started by anybody who signs in."#,
        ),
        (
            "{page: {roles: [resident]}}",
            r#""quote" can be started by people with the role resident."#,
        ),
        (
            "{page: {roles: [officer, clerk]}, machine: {roles: [tax-office]}}",
            r#""quote" can be started by people with one of the roles officer, clerk and by systems with the role tax-office."#,
        ),
        (
            "{machine: {roles: [tax-office, customs]}}",
            r#""quote" can be started by systems with one of the roles tax-office, customs."#,
        ),
    ] {
        assert_eq!(sentence(callers), text);
    }
    let permit = starter("permit").plan;
    assert_eq!(
        permit.start_sentence("permit_issue"),
        r#""permit_issue" can be started by the event application_submitted of breg.events."#
    );
    // The name on the canvas is what the author and the operator know.
    let mut files = starter("quote").sources().clone();
    replace(
        &mut files,
        "processes/quote.bpmn",
        "<process id=\"quote\"",
        "<process id=\"quote\" name=\"Quote a fee\"",
    );
    let named = load_sources(files).unwrap().plan;
    assert_eq!(
        named.start_sentence("quote"),
        r#""Quote a fee" can be started by systems with the role counter-intake."#
    );
    // The approver reads the same sentence in the summary and in the review.
    let sentence = named.start_sentence("quote");
    assert_eq!(
        named.owner_summary(None).services["quote"].statements[0],
        sentence
    );
}

#[test]
fn opening_a_flow_to_more_people_is_a_risk_in_the_review() {
    let review = |before: &str, after: &str| {
        let project = |callers: &str| quote_with(&format!("    callers: {callers}\n")).unwrap();
        registry_flow_core::owner_review::proposal(&project(after), Some(&project(before)))
            .unwrap()
            .text()
    };
    let officer = "{page: {roles: [officer]}}";
    let wider = review(officer, "{page: {}}");
    assert!(wider.contains("changes who can start it"), "{wider}");
    assert!(wider.contains("people with the role officer"), "{wider}");
    assert!(wider.contains("anybody who signs in"), "{wider}");
    assert!(!review(officer, officer).contains("changes who can start it"));
    // Another order admits the same people.
    let both = "{page: {roles: [officer, clerk]}}";
    let turned = review(both, "{page: {roles: [clerk, officer]}}");
    assert!(!turned.contains("changes who can start it"), "{turned}");
    // Fewer people is a change and no risk.
    let project = |callers: &str| quote_with(&format!("    callers: {callers}\n")).unwrap();
    let narrower =
        registry_flow_core::owner_review::proposal(&project(officer), Some(&project(both)))
            .unwrap();
    let who = |list: &[String]| list.iter().any(|s| s.contains("who can start it"));
    assert!(who(&narrower.changes) && !who(&narrower.widenings));
}

#[test]
fn the_starts_example_shows_a_page_a_system_a_date_and_an_event() {
    let project = starter("starts");
    let report = project.test();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    assert_eq!(report.examples.len(), 4);
    for (process, start) in [
        (
            "suggest",
            r#""Suggest an item" can be started by anybody who signs in."#,
        ),
        (
            "record",
            r#""Record an item" can be started by people with the role officer and by systems with the role partner-library."#,
        ),
        (
            "count",
            r#""Count the items" can be started by the schedule monday, Monday at 08:00 in Asia/Tokyo."#,
        ),
        (
            "moved",
            r#""Note a moved item" can be started by the event item_moved of breg.items."#,
        ),
    ] {
        assert_eq!(project.plan.start_sentence(process), start);
    }
}
