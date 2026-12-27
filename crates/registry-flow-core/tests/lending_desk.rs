// SPDX-License-Identifier: Apache-2.0
//! A camera lending office. All identifiers and inventory replies are invented.
use registry_flow_core::{load, load_sources, verify, Frame, Index, Project, Stimulus};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};

const CHECKS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/flow/examples/lending-checks"
);
const DESK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/flow/examples/lending-desk"
);
const VENDOR: &str = "vendor/stock_check.flowpkg";

#[test]
fn only_the_two_desks_admit_machines_and_all_ends_have_examples() {
    let supplier = load(CHECKS).unwrap();
    let desk = load(DESK).unwrap();
    assert_eq!(supplier.plan.processes.len(), 1);
    assert!(supplier.plan.callable("sample").is_some());
    let c = desk.plan.composition.as_ref().unwrap();
    let objects = desk.objects();
    assert_eq!(
        objects["process/stock_check"]["usedBy"],
        json!(["pair.body", "pair.lens"])
    );
    assert_eq!(
        objects["process/pair"]["usedBy"],
        json!(["counter.bundle", "locker.pickup"])
    );
    assert_eq!(c.imports.len(), 1);
    assert_eq!(c.imports["stock_check"].process.as_str(), "sample");
    assert_eq!(c.imports["stock_check"].file, VENDOR);
    assert_eq!(desk.plan.processes.len(), 4);
    for (project, ends) in [
        (&supplier, &["clear", "busy", "withdrawn"][..]),
        (
            &desk,
            &["collect", "queue", "refer", "unlock", "retry", "divert"][..],
        ),
    ] {
        assert_eq!(project.plan.profile, "registry-flow/v1alpha2");
        let report = project.test();
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        let actual = report
            .examples
            .values()
            .map(|p| p.end.as_deref().unwrap())
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, ends.iter().copied().collect());
        for p in project.plan.processes.values() {
            if project.plan.callable(&p.id).is_some() {
                assert!(p.definition.callers.is_none() && p.definition.as_service.is_none());
            }
        }
    }
    for (root, role, other) in [
        ("counter", "clerk_machine", "locker_machine"),
        ("locker", "locker_machine", "clerk_machine"),
    ] {
        let request = desk
            .plan
            .parse_input(root, &serde_json::to_vec(&requested_kit()).unwrap())
            .unwrap();
        desk.plan.validate_admission(root, role, &request).unwrap();
        assert_eq!(
            desk.plan
                .validate_admission(root, other, &request)
                .unwrap_err()
                .code,
            "flow.admission.role"
        );
        for process in ["stock_check", "pair"] {
            assert!(!desk.plan.admits_machine_role(process, role));
        }

        assert_eq!(c.bounds[root].depth, 3);
        assert_eq!(c.bounds[root].requests, 2);
        assert_eq!(c.bounds[root].attempts, 4);
        assert_eq!(c.products[root].iter().collect::<Vec<_>>(), ["stock"]);
    }
    let objects = desk.objects();
    assert_eq!(objects["stock_check.query"]["recipient"], "inventory");
    assert_eq!(
        objects["stock_check.query"]["purpose"],
        "check_availability"
    );
    assert_eq!(
        objects["decision/kit_status"]["usedBy"],
        json!(["pair.assess"])
    );
    // The object view names called procedures by reference.
    let mut consumers = Vec::new();
    for (id, obj) in &objects {
        if obj["reference"] == "stock_check" {
            consumers.push(id.as_str());
        }
    }
    assert_eq!(consumers, ["pair.body", "pair.lens"]);
    assert_eq!(objects["counter.bundle"]["reference"], "pair");
    assert_eq!(objects["locker.pickup"]["reference"], "pair");
}

fn requested_kit() -> Value {
    json!({"bodyTag":"B-17","lensTag":"L-39","member":"Synthetic reader"})
}

#[test]
fn each_wait_unlocks_just_its_own_read_once() {
    let desk = load(DESK).unwrap();
    let plan = &desk.plan;
    let pin = plan.composition.as_ref().unwrap().imports["stock_check"]
        .digest
        .as_str();
    let mut waits = BTreeSet::new();
    for (root, site) in [("counter", "bundle"), ("locker", "pickup")] {
        let start = 8_000;
        let mut state = plan.begin(root, root, &requested_kit(), start).unwrap();
        let mut now = start;
        for (part, tag, status) in [("body", "B-17", "shelved"), ("lens", "L-39", "lent")] {
            let due = now + 120_000;
            let waiting = plan.decide(&state, now, Stimulus::Wake).unwrap();
            assert_eq!(waiting.due, Some(due));
            assert!(waiting.intents.is_empty());
            let early = plan
                .decide(&waiting.state, due - 1, Stimulus::Wake)
                .unwrap();
            assert!(early.intents.is_empty() && early.state.pending.is_empty());
            assert_eq!(early.due, Some(due));
            let path = format!("{site}/{part}");
            let wait_path = format!("{path}/settle");
            assert!(!early
                .state
                .completed
                .values()
                .any(|v| v.occurrence.example_path() == wait_path));

            let release = plan.decide(&early.state, due, Stimulus::Wake).unwrap();
            let [read] = release.intents.as_slice() else {
                panic!("expected one read after {path}")
            };
            assert_eq!(read.occurrence.example_path(), format!("{path}/query"));
            assert_eq!(read.call.operation, "stock.inspect");
            assert_eq!(
                plan.invocation(&read.process, &read.call).unwrap(),
                json!({"step":"query","operation":"stock.inspect","values":{"tag":tag}})
            );
            assert_eq!(release.due, Some(state.deadline));
            let mut occurrence = read.occurrence.clone();
            let [Frame::Call { target: parent, .. }, Frame::Call { target, digest, .. }] =
                occurrence.scope.as_slice()
            else {
                panic!("expected two calls above {path}")
            };
            assert_eq!(parent, "pair");
            assert_eq!(target, "stock_check");
            assert_eq!(digest, pin);
            occurrence.step = "settle".into();
            let key = occurrence.key().unwrap();
            let completion = &release.state.completed[&key];
            assert_eq!(completion.occurrence, occurrence);
            assert_eq!(completion.at, due);
            assert!(waits.insert(key));
            let duplicate = plan.decide(&release.state, due, Stimulus::Wake).unwrap();
            assert!(duplicate.intents.is_empty() && duplicate.trace.is_empty());
            assert_eq!(json!(duplicate.state), json!(release.state));

            // The second delay starts when the first owner response arrives.
            now = due + 1_731;
            let observed = plan
                .decide(
                    &duplicate.state,
                    now,
                    Stimulus::Verified {
                        key: read.occurrence.key().unwrap(),
                        output: json!({"status":status,"tag":tag,"bin":"private shelf"}),
                        receipt: format!("invented-{part}"),
                    },
                )
                .unwrap();
            assert!(observed.intents.is_empty());
            if part == "body" {
                assert_eq!(observed.due, Some(now + 120_000));
            } else {
                assert_eq!(observed.due, None);
            }
            state = observed.state;
        }
        assert_eq!(
            state
                .completed
                .values()
                .filter(|c| c.occurrence.step == "settle")
                .count(),
            2
        );
        assert_eq!(state.progress.calls.len(), 2);
        for (part, outcome) in [("body", "clear"), ("lens", "busy")] {
            let path = format!("{site}/{part}");
            let returned = state
                .completed
                .values()
                .find(|c| c.occurrence.example_path() == path)
                .unwrap();
            assert_eq!(returned.output, json!({"outcome":outcome}));
        }
        assert_eq!(state.progress.output, json!({"advice":"later"}));
        assert_eq!(
            state.progress.end.as_deref(),
            Some(if root == "counter" { "queue" } else { "retry" })
        );
        assert!(state.pending.is_empty());
        let after = plan.decide(&state, now + 120_000, Stimulus::Wake).unwrap();
        assert!(after.intents.is_empty() && after.due.is_none());
        assert_eq!(json!(after.state), json!(state));
    }
    assert_eq!(waits.len(), 4);
}

fn edit(files: &mut Index<Vec<u8>>, path: &str, old: &str, new: &str) {
    let s = std::str::from_utf8(&files[path]).unwrap();
    assert!(s.contains(old), "missing fixture fragment in {path}");
    files.insert(path.to_owned(), s.replacen(old, new, 1).into_bytes());
}

#[test]
fn supplier_revisions_change_the_desk_only_after_a_new_import() {
    let supplier = load(CHECKS).unwrap();
    let desk = load(DESK).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let original = tmp.path().join("reviewed.flowpkg");
    let pin = supplier.export_callable(&original).unwrap();
    assert_eq!(desk.sources()[VENDOR], std::fs::read(&original).unwrap());
    assert_eq!(
        desk.plan.composition.as_ref().unwrap().imports["stock_check"]
            .digest
            .as_str(),
        pin
    );

    let installed = tmp.path().join("approved");
    let before = desk.build(&installed).unwrap();
    let mut draft = supplier.sources().clone();
    edit(&mut draft, "flow.yaml", "version: \"1\"", "version: \"2\"");
    edit(&mut draft, "processes/sample.bpmn", "PT2M", "PT1M");
    let revision = load_sources(draft).unwrap();
    let replacement = tmp.path().join("revision.flowpkg");
    let next = revision.export_callable(&replacement).unwrap();
    assert_ne!(pin, next);

    let mut swapped = desk.sources().clone();
    swapped.insert(VENDOR.to_owned(), std::fs::read(&replacement).unwrap());
    let errors = load_sources(swapped).unwrap_err();
    assert_eq!(errors[0].code, "flow.import.digest");
    assert_eq!(errors[0].file, VENDOR);
    let revised =
        Project::import_callable(Path::new(DESK), &replacement, "sample", "stock_check").unwrap();
    assert_eq!(
        revised.plan.composition.as_ref().unwrap().imports["stock_check"]
            .digest
            .as_str(),
        next
    );
    let review = revised.review(&desk);
    assert!(review.processes.contains_key("stock_check"));
    let owner = registry_flow_core::owner_review::proposal(&revised, Some(&desk)).unwrap();
    let statement = owner.text();
    for caller in ["counter", "locker", "pair"] {
        assert!(
            statement.contains(&format!("{caller} uses the changed procedure stock_check.")),
            "missing affected caller {caller}"
        );
    }
    let updated = tmp.path().join("revised");
    let after = revised.build(&updated).unwrap();
    assert_ne!(before, after);
    assert!(verify(&updated, &before).is_err());
    let old = verify(&installed, &before).unwrap();
    let new = verify(&updated, &after).unwrap();
    for (project, delay) in [(&desk, 120_000), (&old, 120_000), (&new, 60_000)] {
        for root in ["counter", "locker"] {
            let e = project
                .plan
                .begin("kit", root, &requested_kit(), 0)
                .unwrap();
            assert_eq!(
                project.plan.decide(&e, 0, Stimulus::Wake).unwrap().due,
                Some(delay)
            );
        }
    }
    assert_eq!(load(DESK).unwrap().digest().unwrap(), before);
}

#[test]
fn private_fields_are_refused_at_both_return_boundaries() {
    let mut supplier = load(CHECKS).unwrap().sources().clone();
    let exposed = "clear:
          fields:
            location: {from: query.bin, type: string, maximumLength: 24, publish: true}";
    edit(&mut supplier, "flow.yaml", "clear: {}", exposed);
    let err = load_sources(supplier).unwrap_err();
    assert_eq!(err[0].code, "flow.call.contract");
    assert_eq!(err[0].field, "clear.location");

    let mut desk = load(DESK).unwrap().sources().clone();
    edit(
        &mut desk,
        "processes/counter.bpmn",
        "from=\"bundle.advice\"",
        "from=\"request.member\"",
    );
    let err = load_sources(desk).unwrap_err();
    assert_eq!(err[0].code, "flow.mapping.invalid");
    assert_eq!(err[0].field, "collect.advice");
}

#[test]
fn misordered_reads_incorrect_disclosures_and_wrong_tags_cannot_pass_review() {
    let desk = load(DESK).unwrap();
    let case = "examples/collect.json";
    for (field, replacement, code) in [
        ("/events/0/advanceSeconds", json!(119), "flow.example.order"),
        (
            "/events/1/step",
            json!("bundle/lens/query"),
            "flow.example.order",
        ),
        (
            "/events/3/response/tag",
            json!("B-17"),
            "flow.execution.unexpected",
        ),
        (
            "/expect/disclosures/bundle~1body~1query/fields",
            json!(["tag", "member"]),
            "flow.example.mismatch",
        ),
    ] {
        let mut files = desk.sources().clone();
        let mut example: Value = serde_json::from_slice(&files[case]).unwrap();
        *example.pointer_mut(field).unwrap() = replacement;
        files.insert(case.into(), serde_json::to_vec(&example).unwrap());
        let draft = load_sources(files).unwrap();
        let report = draft.test();
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.file == case && d.code == code),
            "{:?}",
            report.diagnostics
        );
        let tmp = tempfile::tempdir().unwrap();
        assert!(draft.build(tmp.path().join("refused")).is_err());
    }
}

// A checked, origin-constrained read must still dispatch at its due time.
#[test]
fn a_tag_bound_to_its_callable_start_reaches_inventory() {
    let mut files = load(CHECKS).unwrap().sources().clone();
    let name = "contracts/providers/lending.inventory.json";
    let mut stock: Value = serde_json::from_slice(&files[name]).unwrap();
    stock["operations"]["inspect"][0]["origins"] =
        json!({"tag":{"group":"item","start":true,"field":"tag"}});
    files.insert(name.into(), serde_json::to_vec(&stock).unwrap());
    let guarded = load_sources(files).expect("the checker accepts this callable's own tag");
    let plan = &guarded.plan;
    let input = json!({"tag":"C-23"});
    let run = plan.begin("origin-check", "sample", &input, 0).unwrap();
    let wait = plan.decide(&run, 0, Stimulus::Wake).unwrap();
    assert_eq!(wait.due, Some(120_000));
    assert!(wait.intents.is_empty());
    let release = plan
        .decide(&wait.state, 120_000, Stimulus::Wake)
        .expect("the callable has a confirmed tag from its start, before any private read receipt");
    assert_eq!(release.intents.len(), 1);
    assert_eq!(release.intents[0].call.values, input);
    assert!(guarded.test().diagnostics.is_empty());
}
