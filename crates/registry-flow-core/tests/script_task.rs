// SPDX-License-Identifier: Apache-2.0
//! File-only local calculations through the same reader and evaluator used by the host.
use registry_flow_core::{load, load_sources, verify, Basis, Execution, Index, Project, Stimulus};
use serde_json::{json, Value};
use std::path::Path;

const ROOT: &str = "flow.yaml";
const XML: &str = "processes/account.bpmn";
const RH: &str = "scripts/credit_days.rhai";
const CONTRACT: &str = "contracts/providers/desk.attendance.json";

fn project() -> Project {
    load(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/script_task")).unwrap()
}

fn replace(files: &mut Index<Vec<u8>>, file: &str, old: &str, new: &str) {
    let source = std::str::from_utf8(&files[file]).unwrap();
    assert!(source.contains(old), "{old}");
    files.insert(file.into(), source.replace(old, new).into_bytes());
}

#[test]
fn checked_calculation_is_local_bounded_and_survives_a_wait() {
    let project = project();
    let plan = &project.plan;
    let process = &plan.processes["account"];
    let credit = &process.steps["credit"];
    assert_eq!(credit.local_outputs["credited"].basis, Basis::Derived);
    assert!(!credit.local_outputs["credited"].publish);
    assert_eq!(
        process.direct_source("record.days"),
        Some("credit.credited")
    );
    let c = plan.composition.as_ref().unwrap();
    assert!(c.requirements["account"].features.contains("local-script"));
    assert!(c.requirements["account"].operations.is_empty());
    assert_eq!(c.scripts["credit_days"].entry.as_str(), "transform");
    let objects = project.objects();
    for dependency in ["account.attendance", "account.leave", "script/credit_days"] {
        assert!(objects["account.credit"]["dependencies"]
            .as_array()
            .unwrap()
            .contains(&json!(dependency)));
    }
    assert_eq!(
        objects["script/credit_days"]["usedBy"],
        json!(["account.credit"])
    );
    assert!(project.test().diagnostics.is_empty());
    for (days, excused, expected) in [(0, 0, 0), (12, 3, 15), (31, 31, 31)] {
        let start = plan
            .begin("run", "account", &json!({"days":days,"excused":excused}), 0)
            .unwrap();
        let change = plan.decide(&start, 0, Stimulus::Wake).unwrap();
        assert!(!change.state.progress.values.contains_key("credit.credited"));
        assert!(change.intents.is_empty() && change.state.pending.is_empty());
        assert_eq!(change.due, Some(1000));
        let checkpoint: Execution =
            serde_json::from_slice(&serde_json::to_vec(&change.state).unwrap()).unwrap();
        let resume = || plan.decide(&checkpoint, 1000, Stimulus::Wake).unwrap();
        let done = resume();
        assert_eq!(json!(done.state), json!(resume().state));
        assert_eq!(done.state.progress.values["record.days"], expected);
        assert_eq!(done.state.progress.end.as_deref(), Some("done"));
        assert_eq!(done.state.progress.output, json!({}));
        assert_eq!(
            done.state
                .progress
                .route
                .iter()
                .filter(|id| *id == "credit")
                .count(),
            1
        );
        assert!(done.intents.is_empty() && done.state.progress.calls.is_empty());
        assert!(!serde_json::to_string(&done.state.progress)
            .unwrap()
            .contains("inputDigest"));
    }
    for value in [
        json!({"days":-1,"excused":1}),
        json!({"days":0,"excused":32}),
        json!({"days":1}),
        json!({"days":1,"excused":1,"proof":true}),
    ] {
        assert!(plan.begin("run", "account", &value, 0).is_err());
    }
}

#[test]
fn reviewed_package_pins_source_interpreter_helpers_and_limits_without_the_ast() {
    let project = project();
    let tmp = tempfile::tempdir().unwrap();
    let package = tmp.path().join("package");
    let approval = project.build(&package).unwrap();
    assert_eq!(approval, project.digest().unwrap());
    let rebuilt = verify(&package, &approval).unwrap();
    let source = &project.sources()[RH];
    assert_eq!(std::fs::read(package.join(RH)).unwrap(), *source);
    let pin = &rebuilt.plan.composition.as_ref().unwrap().script_pins["credit_days"];
    assert_eq!(
        pin,
        &registry_flow_core::script::Pins::new(source, Default::default())
    );
    let compiled = std::fs::read_to_string(package.join("plan.json")).unwrap();
    assert!(compiled.contains("sourceDigest") && compiled.contains("maximumOperations"));
    assert!(!compiled.contains("fn transform") && !compiled.contains("compiledScripts"));
    std::fs::write(package.join(RH), b"fn transform(d) { #{credited: 0} }").unwrap();
    assert!(verify(&package, &approval).is_err());
    let mut revision = project.sources().clone();
    replace(&mut revision, RH, "31)", "30)");
    assert_ne!(load_sources(revision).unwrap().digest().unwrap(), approval);
}

#[test]
fn explicit_proposed_input_is_never_upgraded_to_derived_or_confirmed() {
    let mut files = project().sources().clone();
    let mut provider: Value = serde_json::from_slice(&files[CONTRACT]).unwrap();
    provider["requests"]["report"]["fields"]["excused"]["basis"] = json!("proposed");
    files.insert(CONTRACT.into(), serde_json::to_vec(&provider).unwrap());
    assert!(load_sources(files.clone()).is_err());
    replace(
        &mut files,
        ROOT,
        "excused: {type: integer, minimum: 0, maximum: 31, basis: confirmed}",
        "excused: {type: integer, minimum: 0, maximum: 31, basis: proposed}",
    );
    let reviewed = load_sources(files.clone()).unwrap();
    for (id, key) in [("credit", "credited"), ("record", "days")] {
        assert_eq!(
            reviewed.plan.processes["account"].steps[id].local_outputs[key].basis,
            Basis::Proposed
        );
    }
    assert!(reviewed.test().diagnostics.is_empty());
    for basis in ["derived", "confirmed"] {
        let mut bad = files.clone();
        replace(
            &mut bad,
            ROOT,
            "maximum: 31}",
            &format!("maximum: 31, basis: {basis}}}"),
        );
        assert!(load_sources(bad).is_err());
    }
}

#[test]
fn incompatible_mappings_inline_or_mutable_code_and_injected_claims_are_refused() {
    let fixture = project();
    for (file, old, new) in [
        (ROOT, "v1alpha2", "v1alpha1"),
        (ROOT, "runtime: rhai", "runtime: js"),
        (ROOT, "scripts/credit_days.rhai", "../credit_days.rhai"),
        (ROOT, "maximum: 31}", "maximum: 31, publish: true}"),
        (ROOT, "maximum: 31}", "maximum: 31, basis: confirmed}"),
        (
            ROOT,
            "type: integer, minimum: 0, maximum: 31}",
            "type: reference}",
        ),
        (
            ROOT,
            "maximum: 31, basis: confirmed",
            "maximum: 30, basis: confirmed",
        ),
        (
            ROOT,
            "runtime: rhai",
            "runtime: rhai\n    ownerReceipt: true",
        ),
        (XML, "scriptTask", "task"),
        (XML, "scriptFormat=\"rhai\"", "scriptFormat=\"javascript\""),
        (
            XML,
            "</scriptTask>",
            "<script>fn transform(input) {}</script></scriptTask>",
        ),
        (XML, "ref=\"credit_days\"", "ref=\"missing\""),
        (XML, "name=\"excused\"", "name=\"extra\""),
        (XML, "name=\"excused\"", "name=\"attended\""),
        (XML, "from=\"leave.days\"", "value=\"5\""),
        (XML, "from=\"leave.days\"", "from=\"record.days\""),
        (
            XML,
            "</flow:script>",
            "<flow:source name=\"proof\" from=\"leave.days\"/></flow:script>",
        ),
        (RH, "transform(input)", "transform(a,b)"),
        (
            RH,
            "fn transform",
            "import \"mutable\" as code; fn transform",
        ),
        (RH, "fn transform", "fn wrong"),
    ] {
        let mut files = fixture.sources().clone();
        replace(&mut files, file, old, new);
        assert!(load_sources(files).is_err(), "{file}: {old} -> {new}");
    }
    let mut legacy = fixture.sources().clone();
    legacy.remove(RH);
    legacy.remove("examples/credit.json");
    let manifest = std::str::from_utf8(&legacy[ROOT])
        .unwrap()
        .split_once("scripts:\n")
        .unwrap()
        .0;
    legacy.insert(
        ROOT.into(),
        manifest
            .replace("v1alpha2", "v1alpha1")
            .replace(
                "kind: FlowProject",
                "kind: FlowProject\ncapabilityVersion: 2",
            )
            .into_bytes(),
    );
    replace(&mut legacy, CONTRACT, "v1alpha2", "v1alpha1");
    assert!(load_sources(legacy)
        .unwrap_err()
        .iter()
        .any(|d| d.code == "flow.xml.unsupported" && d.object_id == "credit"));

    let mut files = fixture.sources().clone();
    files.insert("scripts/unused.rhai".into(), files[RH].clone());
    assert!(load_sources(files.clone()).is_err());
    let script = std::str::from_utf8(&files[ROOT])
        .unwrap()
        .split_once("scripts:\n")
        .unwrap()
        .1
        .replace("credit_days", "unused");
    files
        .get_mut(ROOT)
        .unwrap()
        .extend_from_slice(script.as_bytes());
    assert!(load_sources(files)
        .unwrap_err()
        .iter()
        .any(|d| d.code == "flow.script.unused"));
}

#[test]
fn fallible_expressions_and_malformed_outputs_produce_no_fallback_or_effect() {
    for (expression, code) in [
        ("#{credited: 32}", "flow.script.output"),
        ("#{credited: 5, receipt: 1}", "flow.script.output"),
        ("#{credited: 3 / input.excused}", "flow.script.arithmetic"),
    ] {
        let mut files = project().sources().clone();
        files.insert(
            RH.into(),
            format!("fn transform(input) {{ {expression} }}").into_bytes(),
        );
        let plan = load_sources(files).unwrap().plan;
        let before = plan
            .begin("run", "account", &json!({"days":1,"excused":0}), 0)
            .unwrap();
        let failure = plan.decide(&before, 0, Stimulus::Wake).unwrap_err();
        assert_eq!(failure.code, code);
        assert_eq!(failure.file, RH);
        assert!(before.progress.values.is_empty() && before.pending.is_empty());
    }
}

#[test]
fn callable_import_carries_only_the_reviewed_script_and_transitive_requirement() {
    let mut files = project().sources().clone();
    let mut supplier = files.clone();
    supplier.remove(CONTRACT);
    supplier.remove("examples/credit.json");
    replace(
        &mut supplier,
        ROOT,
        "    callers: {machine: {roles: [accounting]}}\nconnections: {office: desk.attendance}",
        r#"    callable:
      inputs:
        days: {type: integer, minimum: 0, maximum: 31, basis: confirmed}
        excused: {type: integer, minimum: 0, maximum: 31, basis: confirmed}
      returns:
        done:
          fields:
            credited: {type: integer, minimum: 0, maximum: 31, from: record.days}"#,
    );
    replace(
        &mut supplier,
        XML,
        r#"<extensionElements><flow:request ref="office.report"/></extensionElements>"#,
        "",
    );
    replace(&mut supplier, XML, "attendance.", "start.");
    let child = load_sources(supplier).unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("review.flowpkg");
    let digest = child.export_callable(&path).unwrap();
    let vendor = "vendor/review.flowpkg";
    files.insert(vendor.into(), std::fs::read(path).unwrap());
    files.remove(RH);
    files.remove("examples/credit.json");
    let manifest = std::str::from_utf8(&files[ROOT])
        .unwrap()
        .split_once("scripts:\n")
        .unwrap()
        .0;
    let manifest = format!("{manifest}imports:\n  review: {{file: {vendor}, process: account, digest: \"{digest}\"}}\n");
    files.insert(ROOT.into(), manifest.into_bytes());
    let xml = std::str::from_utf8(&files[XML])
        .unwrap()
        .split_once("<task ")
        .unwrap()
        .0;
    files.insert(
        XML.into(),
        format!(
            r#"{xml}<callActivity id="assess" calledElement="review">
        <extensionElements>
          <flow:input name="days" from="attendance.days"/>
          <flow:input name="excused" from="attendance.excused"/>
        </extensionElements>
      </callActivity>
      <task id="accounted"><extensionElements><flow:prepare>
        <flow:input name="days" from="assess.credited"/>
        <flow:project name="days" from="days"/>
      </flow:prepare></extensionElements></task>
      <endEvent id="done"/>
      <sequenceFlow id="entered" sourceRef="attendance" targetRef="assess"/>
      <sequenceFlow id="returned" sourceRef="assess" targetRef="accounted"/>
      <sequenceFlow id="finished" sourceRef="accounted" targetRef="done"/>
    </process></definitions>"#
        )
        .into_bytes(),
    );
    let reviewed = load_sources(files.clone()).unwrap();
    let c = reviewed.plan.composition.as_ref().unwrap();
    assert!(c.requirements["account"].features.contains("local-script"));
    assert_eq!(
        c.script_pins["review__credit_days"],
        child.plan.composition.as_ref().unwrap().script_pins["credit_days"]
    );
    let state = reviewed
        .plan
        .begin("run", "account", &json!({"days":17,"excused":4}), 0)
        .unwrap();
    let waiting = reviewed.plan.decide(&state, 0, Stimulus::Wake).unwrap();
    let done = reviewed
        .plan
        .decide(&waiting.state, 1000, Stimulus::Wake)
        .unwrap();
    assert_eq!(done.state.progress.end.as_deref(), Some("done"));
    assert_eq!(done.state.progress.values["accounted.days"], 21);
    assert!(done.intents.is_empty() && waiting.intents.is_empty());
    files.get_mut(vendor).unwrap().push(b' ');
    assert!(load_sources(files).is_err());
}

#[test]
fn checkpoint_keeps_a_single_private_result_and_rejects_missing_or_damaged_records() {
    let project = project();
    let plan = &project.plan;
    let start = plan
        .begin("recovery", "account", &json!({"days":14,"excused":3}), 0)
        .unwrap();
    let waiting = plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let (key, done) = waiting
        .state
        .completed
        .iter()
        .find(|(_, d)| d.occurrence.step == "credit")
        .unwrap();
    assert_eq!(done.occurrence.key().unwrap(), *key);
    assert_eq!(done.output, json!({}));
    assert!(done.receipt.is_none());
    let saved = json!(waiting.state);
    let result = &saved["completed"][key]["script"]["record"];
    assert_eq!(result["script"], "credit_days");
    assert_eq!(result["output"], json!({"credited":17}));
    assert!(result["inputDigest"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert_eq!(saved["scopes"][0]["scriptRefs"]["credit"], key.as_str());
    assert!(saved["scopes"][0]["values"]
        .get("credit.credited")
        .is_none());
    assert_eq!(saved.to_string().matches("inputDigest").count(), 1);
    let report = project.test();
    assert!(report.diagnostics.is_empty());
    assert!(!json!(report).to_string().contains("credit.credited"));
    let mut wrong = project.clone();
    wrong
        .examples
        .get_mut("examples/credit.json")
        .unwrap()
        .expect
        .values
        .insert("credit.credited".into(), json!(1));
    let report = wrong.test();
    assert!(report
        .diagnostics
        .iter()
        .any(|d| d.code == "flow.example.mismatch" && d.path == "/expect/values/credit.credited"));
    assert!(!json!(report.examples)
        .to_string()
        .contains("credit.credited"));
    assert!(plan
        .decide(
            &waiting.state,
            0,
            Stimulus::Verified {
                key: key.clone(),
                output: json!({"credited":20}),
                receipt: "untrusted".into(),
            }
        )
        .is_err());
    let mut changed = plan.clone();
    changed
        .composition
        .as_mut()
        .unwrap()
        .script_pins
        .get_mut("credit_days")
        .unwrap()
        .helpers = "changed".into();
    assert!(changed
        .decide(&waiting.state, 1000, Stimulus::Wake)
        .is_err());
    let mut upgraded = plan.clone();
    upgraded
        .composition
        .as_mut()
        .unwrap()
        .script_pins
        .get_mut("credit_days")
        .unwrap()
        .engine = "rhai-next".into();
    let error = upgraded
        .decide(&waiting.state, 1000, Stimulus::Wake)
        .unwrap_err();
    assert_eq!(error.code, "flow.script.recovery");
    let duplicate = plan.decide(&waiting.state, 0, Stimulus::Wake).unwrap();
    assert_eq!(json!(duplicate.state), saved);

    let wake = |value: Value| {
        plan.decide(
            &serde_json::from_value(value).unwrap(),
            1000,
            Stimulus::Wake,
        )
    };
    assert_eq!(
        wake(saved.clone()).unwrap().state.progress.values["record.days"],
        17
    );
    for damage in 0..8 {
        let mut bad = saved.clone();
        let entry = &mut bad["completed"][key];
        match damage {
            0 => {
                entry.as_object_mut().unwrap().remove("script");
            }
            1 => entry["script"]["record"]["output"]["credited"] = json!(18),
            2 => {
                entry["script"]["record"]["inputDigest"] =
                    json!(format!("sha256:{}", "0".repeat(64)))
            }
            3 => entry["script"]["producers"] = json!(["alien"]),
            4 => entry["occurrence"]["run"] = json!("another"),
            5 => {
                bad["completed"].as_object_mut().unwrap().remove(key);
            }
            6 => bad["scopes"][0]["values"]["leave.days"] = json!(4),
            _ => bad["scopes"][0]["scriptRefs"]["credit"] = json!("other"),
        }
        assert!(wake(bad).is_err(), "accepted damaged record {damage}");
    }
}

#[test]
fn concurrent_children_use_full_item_and_call_keys_without_sibling_results() {
    let source = project();
    let mut files = source.sources().clone();
    files.remove("examples/credit.json");
    files.remove(CONTRACT);
    let scripts = std::str::from_utf8(&files[ROOT])
        .unwrap()
        .split_once("scripts:\n")
        .unwrap()
        .1;
    let manifest = format!(
        r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {{id: register_days, version: "1"}}
processes:
  register_days:
    file: processes/parent.bpmn
    callable:
      inputs:
        members:
          type: collection
          basis: confirmed
          maximumItems: 2
          maximumBytes: 2048
          identity: person
          items:
            person: {{type: reference, basis: confirmed}}
            days: {{type: integer, minimum: 0, maximum: 31, basis: confirmed}}
            excused: {{type: integer, minimum: 0, maximum: 31, basis: confirmed}}
      returns: {{finished: {{}}}}
  account:
    file: processes/account.bpmn
    callable:
      inputs:
        days: {{type: integer, minimum: 0, maximum: 31, basis: confirmed}}
        excused: {{type: integer, minimum: 0, maximum: 31, basis: confirmed}}
      returns:
        done:
          fields:
            total: {{type: integer, minimum: 0, maximum: 31, from: record.days}}
scripts:
{scripts}"#
    );
    files.insert(ROOT.into(), manifest.into_bytes());
    replace(
        &mut files,
        XML,
        r#"<extensionElements><flow:request ref="office.report"/></extensionElements>"#,
        "",
    );
    replace(&mut files, XML, "attendance.", "start.");
    files.insert("processes/parent.bpmn".into(),br#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:parent">
    <process id="register_days" isExecutable="true">
      <startEvent id="begin"/>
      <parallelGateway id="fork"/>
      <callActivity id="assess" calledElement="account">
        <extensionElements>
          <flow:items from="start.members" item="member" output="credits" concurrency="2"/>
          <flow:input name="days" from="member.days"/>
          <flow:input name="excused" from="member.excused"/>
        </extensionElements>
        <multiInstanceLoopCharacteristics/>
      </callActivity>
      <intermediateCatchEvent id="sibling"><timerEventDefinition><timeDuration>PT2S</timeDuration></timerEventDefinition></intermediateCatchEvent>
      <parallelGateway id="join"/>
      <endEvent id="finished"/>
      <sequenceFlow id="entry" sourceRef="begin" targetRef="fork"/>
      <sequenceFlow id="accounting" sourceRef="fork" targetRef="assess"/>
      <sequenceFlow id="other" sourceRef="fork" targetRef="sibling"/>
      <sequenceFlow id="result" sourceRef="assess" targetRef="join"/>
      <sequenceFlow id="time" sourceRef="sibling" targetRef="join"/>
      <sequenceFlow id="end" sourceRef="join" targetRef="finished"/>
    </process></definitions>"#.to_vec());
    let p = load_sources(files).unwrap();
    let start = p
        .plan
        .begin(
            "parallel",
            "register_days",
            &json!({"members":[
                {"person":"A","days":9,"excused":1},{"person":"B","days":12,"excused":2}
            ]}),
            0,
        )
        .unwrap();
    let wait = p.plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let records = wait
        .state
        .completed
        .iter()
        .filter(|(_, r)| r.occurrence.step == "credit")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    let saved = json!(wait.state);
    for (key, done) in &records {
        assert_eq!(done.occurrence.scope.len(), 3);
        assert_eq!(done.occurrence.key().unwrap(), key.as_str());
        assert!(saved["completed"][key.as_str()]["script"]["record"]["inputDigest"].is_string());
    }
    let mut swapped = saved.clone();
    let a = records[0].0.as_str();
    let b = records[1].0.as_str();
    swapped["completed"][a]["script"] = saved["completed"][b]["script"].clone();
    let resume = |state: Value| {
        p.plan.decide(
            &serde_json::from_value(state).unwrap(),
            1000,
            Stimulus::Wake,
        )
    };
    assert!(resume(swapped).is_err());
    let scopes = saved["scopes"].as_array().unwrap();
    for scope in scopes.iter().filter(|s| s["process"] != "account") {
        assert!(scope.get("scriptRefs").is_none());
        assert!(!scope.to_string().contains("credit.credited"));
    }
    let resumed = resume(saved).unwrap();
    let result = resumed
        .state
        .completed
        .values()
        .find(|r| r.occurrence.step == "assess")
        .unwrap();
    assert_eq!(
        result.output["credits"],
        json!([{"total":10,"outcome":"done"},{"total":14,"outcome":"done"}])
    );
    let done = p.plan.decide(&resumed.state, 2000, Stimulus::Wake).unwrap();
    assert_eq!(done.state.progress.end.as_deref(), Some("finished"));
    // Finished child frames have been dropped. Their exact records remain pinned.
    let mut retired = json!(done.state);
    retired["completed"][a]["script"]["record"]["output"]["credited"] = json!(11);
    assert!(p
        .plan
        .decide(
            &serde_json::from_value(retired).unwrap(),
            2000,
            Stimulus::Wake
        )
        .is_err());
}

#[test]
fn chained_scripts_restore_in_dependency_order_and_compare_only_when_requested() {
    let mut files = project().sources().clone();
    files.get_mut(ROOT).unwrap().extend_from_slice(
        br#"  carry:
    runtime: rhai
    file: scripts/carry.rhai
    inputs:
      days: {type: integer, minimum: 0, maximum: 31, basis: derived}
    outputs:
      credited: {type: integer, minimum: 0, maximum: 31}
"#,
    );
    files.insert(
        "scripts/carry.rhai".into(),
        b"fn transform(input) { #{credited: input.days} }".to_vec(),
    );
    replace(
        &mut files,
        XML,
        "<intermediateCatchEvent",
        r#"<scriptTask id="adjust" scriptFormat="rhai">
      <extensionElements><flow:script ref="carry">
        <flow:input name="days" from="credit.credited"/>
      </flow:script></extensionElements>
    </scriptTask><intermediateCatchEvent"#,
    );
    replace(
        &mut files,
        XML,
        r#"sourceRef="credit" targetRef="pause"/>"#,
        r#"sourceRef="credit" targetRef="adjust"/>
    <sequenceFlow id="adjusted" sourceRef="adjust" targetRef="pause"/>"#,
    );
    replace(
        &mut files,
        XML,
        r#"name="credited" from="credit.credited""#,
        r#"name="credited" from="adjust.credited""#,
    );
    let p = load_sources(files).unwrap();
    let start = p
        .plan
        .begin("chain", "account", &json!({"days":10,"excused":7}), 0)
        .unwrap();
    let wait = p.plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let saved = json!(wait.state);
    assert_eq!(saved.to_string().matches("inputDigest").count(), 2);
    let recovered: Execution = serde_json::from_value(saved).unwrap();
    let done = p.plan.decide(&recovered, 1000, Stimulus::Wake).unwrap();
    assert_eq!(done.state.progress.values["record.days"], 17);
    for id in ["adjust.credited", "credit.credited"] {
        assert!(!done.state.progress.values.contains_key(id));
    }
    assert!(p.test().diagnostics.is_empty());
}

#[test]
fn the_ordinary_exit_keeps_the_calculation_through_a_restart() {
    let mut files = project().sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    replace(
        &mut files,
        CONTRACT,
        r#""fields": {"#,
        r#""fields": {
      "result": {"type":"code","codes":["ready","retry"],"basis":"confirmed"},"#,
    );
    replace(
        &mut files,
        XML,
        "<definitions ",
        r#"<definitions expressionLanguage="urn:registry:flow:condition:1"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" "#,
    );
    replace(
        &mut files,
        XML,
        r#"targetRef="credit"/>"#,
        r#"targetRef="again"/>
        <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
        <sequenceFlow id="enter" sourceRef="again" targetRef="credit"/>
        <sequenceFlow id="last" sourceRef="again" targetRef="limit"/>
        <endEvent id="limit"/>"#,
    );
    replace(
        &mut files,
        XML,
        r#"targetRef="record"/>"#,
        r#"targetRef="result"/>
        <exclusiveGateway id="result" default="back"/>
        <sequenceFlow id="back" sourceRef="result" targetRef="again"/>
        <sequenceFlow id="leave_round" sourceRef="result" targetRef="later">
          <conditionExpression xsi:type="tFormalExpression">attendance.result = "ready"</conditionExpression>
        </sequenceFlow>
        <intermediateCatchEvent id="later"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>
        <sequenceFlow id="resume" sourceRef="later" targetRef="record"/>"#,
    );
    let plan = load_sources(files).unwrap().plan;
    let input = json!({"days":10,"excused":7,"result":"ready"});
    let start = plan.begin("run", "account", &input, 0).unwrap();
    let first = plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let exit = plan.decide(&first.state, 1000, Stimulus::Wake).unwrap();
    assert_eq!(exit.due, Some(2000));
    let checkpoint = serde_json::from_slice(&serde_json::to_vec(&exit.state).unwrap()).unwrap();
    let done = plan.decide(&checkpoint, 2000, Stimulus::Wake).unwrap();
    assert_eq!(done.state.progress.values["record.days"], 17);
}
