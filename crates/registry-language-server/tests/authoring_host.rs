// SPDX-License-Identifier: Apache-2.0
//! The two host commands consume admitted bytes, never a project path.
use registry_language_server::authoring::{Basis, File, Snapshot, PROTOCOL};
use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn host(command: &str, body: Value, ok: bool) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_registry-language-server"))
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.success(),
        ok,
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}
const REVIEW: &str = "--authoring-review";
fn pair(file: &str, before: &str, after: &str) -> Value {
    let snapshot = |source: &str, basis| Snapshot {
        selection: file.into(),
        basis,
        files: vec![File::source(file.into(), source, 0)],
    };
    json!({"protocol":PROTOCOL,"before":snapshot(before,Basis::Saved),"after":snapshot(after,Basis::Review)})
}
#[test]
fn only_the_reviewed_owner_classifies_a_filter_change() {
    let source = include_str!("fixtures/authoring/licences/registry.yaml");
    let changed = source.replace(
        "filterableFields: [licence-number]",
        "filterableFields: [licence-number, holder-name]",
    );
    let mut input = pair("registry.yaml", source, &changed);
    let answer = host(REVIEW, input.clone(), true);
    assert_ne!(answer["beforeRevision"], answer["afterRevision"]);
    assert_eq!(answer["readable"], "unchanged");
    assert_eq!(answer["partial"], false);
    let change = &answer["changes"][0];
    assert_eq!(change["subject"], "filter");
    assert_eq!(change["direction"], "widening");
    assert_eq!(change["after"], json!(["holder-name", "licence-number"]));
    assert_eq!(change["required"], json!(["licence-number"]));
    assert_eq!(change["minimum"], 4);
    let effects = answer["possible"].as_array().expect("affected operations");
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0]["via"], json!(["public-search", "licence"]));
    assert!(!effects[0]["label"].as_str().unwrap().is_empty());
    let untouched = host(REVIEW, pair("registry.yaml", source, source), true);
    assert_eq!(untouched["possible"], json!([]));
    assert_eq!(untouched["partial"], false);
    input["after"]["files"][0]["sha256"] = json!("0".repeat(64));
    assert!(host(REVIEW, input, false).get("changes").is_none());
}
#[test]
fn consent_changes_outside_profiles_keep_the_owner_guard_without_recipient_values() {
    let source = include_str!("../../registry-breg/tests/fixtures/consent-access.yaml");
    for (old, new, warning) in [
        (
            "[wfp-scope]",
            "[wfp-scope, wfp-field]",
            "onto the new client",
        ),
        ("[wfp, ngo-alpha]", "[wfp]", "prefer a new group id"),
        (
            "[wfp, ngo-alpha]",
            "[wfp, ngo-alpha, ngo-beta]",
            "prefer a new group id",
        ),
        (
            "maximumDurationDays: 365",
            "maximumDurationDays: 730",
            "longer than the notice said",
        ),
    ] {
        let changed = source.replace(old, new);
        let result = host(REVIEW, pair("registry.yaml", source, &changed), true);
        let changes = result["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 1, "{warning}");
        let guard = &changes[0];
        assert_eq!(guard["subject"], "consent");
        assert_eq!(guard["direction"], "review-required");
        assert!(guard["reason"].as_str().unwrap().contains(warning));
        assert!(guard.get("before").is_none() && guard.get("after").is_none());
        for hidden in ["wfp", "ngo-", "referral-network", "example.test", "730"] {
            assert!(!guard.to_string().contains(hidden));
        }
        assert_eq!(result["readable"], "unchanged");
        assert_eq!(result["partial"], true);
    }
    let more = source.replace("[wfp-scope]", "[wfp-scope, wfp-field]");
    let reduced = host(REVIEW, pair("registry.yaml", &more, source), true);
    assert_eq!(reduced["changes"][0]["direction"], "narrowing");
    assert!(reduced["changes"][0].get("reason").is_none());
    let reordered = more
        .replace("[wfp-scope, wfp-field]", "[wfp-field, wfp-scope]")
        .replace("[wfp, ngo-alpha]", "[ngo-alpha, wfp]");
    let order_only = host(REVIEW, pair("registry.yaml", &more, &reordered), true);
    assert_eq!(order_only["changes"], json!([]));
    assert_eq!(order_only["partial"], false);
    let unchanged = host(REVIEW, pair("registry.yaml", source, source), true);
    assert_eq!(unchanged["changes"], json!([]));
    assert_eq!(unchanged["partial"], false);
}

#[test]
fn purpose_only_consent_guard_survives_without_exposing_purpose_values() {
    let source = include_str!("../../registry-breg/tests/fixtures/consent-access.yaml");
    let changed = source.replace(
        "requiredPurposes: [food-assistance]",
        "requiredPurposes: [food-assistance, health-referral]",
    );
    let result = host(REVIEW, pair("registry.yaml", source, &changed), true);
    assert_eq!(result["readable"], "unchanged");
    let guards = result["changes"].as_array().unwrap();
    for record in ["person", "enrolment"] {
        let guard = guards
            .iter()
            .find(|change| change["label"] == format!("food-targeting / {record}"))
            .unwrap_or_else(|| panic!("missing consent guard for {record}"));
        assert_eq!(guard["subject"], "consent");
        assert_eq!(guard["direction"], "review-required");
        assert!(guard["reason"]
            .as_str()
            .unwrap()
            .contains("a new profile id is a new scope"));
        assert!(guard.get("before").is_none() && guard.get("after").is_none());
    }
    for value in ["food-assistance", "health-referral"] {
        assert!(!result.to_string().contains(value));
    }
}

#[test]
fn adding_lookups_or_read_paths_retains_consent_review_without_their_values() {
    let source = include_str!("../../registry-breg/tests/fixtures/consent-access.yaml");
    let restricted = source
        .replacen(
            "operations: [get, list, lookup, snapshot, revisions]",
            "operations: [get, list, snapshot, revisions]",
            1,
        )
        .replacen(
            "        lookups:\n        - selector: given-name\n          valueOrigin: request\n",
            "",
            1,
        )
        .replacen(
            "        readPaths:\n        - path: households\n          readableFields: [label]\n",
            "",
            1,
        );
    let result = host(REVIEW, pair("registry.yaml", &restricted, source), true);
    let guards = result["changes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|change| {
            change["subject"] == "consent"
                && change["direction"] == "review-required"
                && change["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("a new profile id is a new scope"))
        })
        .count();
    assert_eq!(guards, 2);
    assert!(result["possible"]
        .as_array()
        .unwrap()
        .contains(&json!({"label":"Read path","via":["food-targeting","household"]})));
    assert!(!result.to_string().contains("selector"));
    assert!(!result.to_string().contains("given-name"));
    assert!(!result.to_string().contains("households"));
}

#[test]
fn preserve_consent_review_and_hide_unrelated_profile_values() {
    let source = include_str!("../../registry-breg/tests/fixtures/consent-access.yaml");
    let changed = source.replace(
        "filterableFields: [district]",
        "filterableFields: [district, given-name]",
    );
    let response = host(REVIEW, pair("registry.yaml", source, &changed), true);
    let change = &response["changes"][0];
    assert_eq!(response["readable"], "unchanged");
    assert_eq!(change["direction"], "review-required");
    assert!(change["reason"].as_str().unwrap().contains("consent"));
    assert!(!response.to_string().contains("principalClaim"));
}
const SERVICE: &str = include_str!(
    "../../../products/platform/examples/service-previews/medical-renewal/service.yaml"
);
const REGISTRY: &str = include_str!(
    "../../../products/platform/examples/service-previews/dhis2-publisher/project/registry.yaml"
);

fn renewal(service: &str) -> Snapshot {
    Snapshot {
        selection: "service.yaml".into(),
        basis: Basis::Editing,
        files: vec![
            File::source("service.yaml".into(), service, 0),
            File::source("project/registry.yaml".into(), REGISTRY, 0),
            File::source("project/plans/issue.rhai".into(),include_str!("../../../products/platform/examples/service-previews/medical-renewal/project/plans/issue.rhai"),0),
            File::source("project/plans/renew.rhai".into(),include_str!("../../../products/platform/examples/service-previews/medical-renewal/project/plans/renew.rhai"),0),
        ],
    }
}

#[test]
fn prepare_real_renewal_and_invalidate_missing_or_mismatched_inputs() {
    let discovery = host("--authoring-capabilities", json!({}), true);
    assert_eq!(discovery["hostActions"], json!(["prepare", "review"]));
    let mut body = json!({"protocol":PROTOCOL,"snapshot":renewal(SERVICE)});
    let mode = "--authoring-prepare";
    let result = host(mode, body.clone(), true);
    assert_eq!(result["functions"]["renew"]["products"]["licences"], "breg");
    let reg = &result["registers"]["licences"];
    assert_eq!(reg["project"], "project/registry.yaml");
    assert_eq!(reg["member"], "licences");
    let api: Value = serde_json::from_str(reg["openapi"].as_str().unwrap()).unwrap();
    assert!(api["paths"]
        .as_object()
        .unwrap()
        .keys()
        .any(|p| p.contains("renew")));
    body["snapshot"]["files"].as_array_mut().unwrap().pop();
    assert!(host(mode, body, false).get("registers").is_none());
}

fn prepare(snapshot: &Snapshot) -> Value {
    host(
        "--authoring-prepare",
        json!({"protocol":PROTOCOL,"snapshot":snapshot}),
        true,
    )
}

#[test]
fn prepare_scopes_type_bindings_to_each_function_and_omits_host_details() {
    let source = SERVICE.replace(
        "functions:\n  renew:\n",
        "connections:
  ledger: {kind: postgres, migrations: migrations/ledger}
  relay: {kind: tcp}
store: {collections: [letters, receipts]}
functions:
  notify:
    callers:
      webhook: {scheme: standard-webhooks, secret: session-only, delivery: inline}
    connections: [relay]
    store: [letters]
  renew:
    secrets: [dispatch-key]
    connections: [ledger]
    store: [receipts]
    outbound: [example.invalid]
",
    );
    let result = prepare(&renewal(&source));
    assert_eq!(
        result["functions"],
        json!({
            "notify": {
                "page":false, "public":false, "products":{}, "serviceProducts":{},
                "secrets":[], "connections":[{"name":"relay", "kind":"tcp"}], "store":["letters"]
            },
            "renew": {
                "page":true, "public":false, "products":{"licences":"breg"}, "serviceProducts":{},
                "secrets":["dispatch-key"], "connections":[{"name":"ledger", "kind":"postgres"}],
                "store":["receipts"]
            }
        })
    );
    let serialized = result.to_string();
    for omitted in ["session-only", "migrations/ledger", "example.invalid"] {
        assert!(!serialized.contains(omitted));
    }
}

#[test]
fn prepare_names_the_client_member_of_each_reference() {
    let service = |projects: &str, product: &str| {
        SERVICE
            .replace(
                "products:\n",
                &format!("products:\n  casework: {{projects: {{{projects}}}}}\n"),
            )
            .replace(
                "asCaller: [licences]",
                &format!("asCaller: [licences, {product}]"),
            )
            .replace(
                "breg: [licence-holder]",
                &format!("breg: [licence-holder]\n      {product}: [staff]"),
            )
    };
    let one = prepare(&renewal(&service(
        "north-office: {path: north}",
        "casework",
    )));
    assert_eq!(
        one["members"],
        json!({"casework":"casework", "licences":"licences"})
    );
    let several = prepare(&renewal(&service(
        "north-office: {path: north}, south-office: {path: south}",
        "north-office",
    )));
    assert_eq!(
        several["members"],
        json!({"licences":"licences", "north-office":"northOffice"})
    );
    assert_eq!(
        several["functions"]["renew"]["products"],
        json!({"licences":"breg", "north-office":"casework"})
    );
}

#[test]
fn prepare_lists_only_consumed_sources_but_revises_the_entire_capture() {
    let mut snapshot = renewal(SERVICE);
    snapshot
        .files
        .push(File::source("archive/registry.yaml".into(), REGISTRY, 0));
    let first = prepare(&snapshot);
    assert_eq!(
        first["dependencies"],
        json!([
            "project/plans/issue.rhai",
            "project/plans/renew.rhai",
            "project/registry.yaml",
            "service.yaml"
        ])
    );
    assert_eq!(first["registers"].as_object().unwrap().len(), 1);
    *snapshot.files.last_mut().unwrap() =
        File::source("archive/registry.yaml".into(), "# changed", 1);
    let next = prepare(&snapshot);
    assert_eq!(first["dependencies"], next["dependencies"]);
    assert_eq!(first["registers"], next["registers"]);
    assert_ne!(first["revision"], next["revision"]);
}

#[test]
fn withdrawing_the_last_caller_preserves_the_declared_client_without_granting_access() {
    let withdrawn = SERVICE.replace("    asCaller: [licences]\n", "");
    let result = prepare(&renewal(&withdrawn));
    let register = &result["registers"]["licences"];
    assert_eq!(register["member"], "licences");
    assert_eq!(register["project"], "project/registry.yaml");
    assert!(register["openapi"].is_string());
    assert_eq!(result["functions"]["renew"]["products"], json!({}));
    assert_eq!(result["functions"]["renew"]["serviceProducts"], json!({}));
    let renamed = withdrawn.replace("      licences:", "      local-licences:");
    let renamed = prepare(&renewal(&renamed));
    assert_eq!(
        renamed["registers"]["local-licences"]["member"],
        "localLicences"
    );
    assert_eq!(renamed["functions"]["renew"]["products"], json!({}));
}

#[test]
fn prepare_includes_declared_modules_and_excludes_unbound_siblings() {
    let mut snapshot = renewal(SERVICE);
    snapshot.files.truncate(1);
    let text = include_str!("fixtures/authoring/licences/registry.yaml");
    let (project, body) = text.split_once("recordTypes:").unwrap();
    let (records, profiles) = body.split_once("accessProfiles:").unwrap();
    let project =
        format!("{project}modules:\n  core: {{version: 0.1.0}}\naccessProfiles:{profiles}");
    let module = format!("apiVersion: id.registrystack.org/formats/breg/module/v1\nkind: BRegModule\nid: core\nversion: 0.1.0\nrecordTypes:{records}");
    snapshot.files.extend([
        File::source("project/registry.yaml".into(), &project, 0),
        File::source("project/modules/core/module.yaml".into(), &module, 0),
        File::source("project/modules/other/module.yaml".into(), &module, 0),
    ]);
    assert_eq!(
        prepare(&snapshot)["dependencies"],
        json!([
            "project/modules/core/module.yaml",
            "project/registry.yaml",
            "service.yaml"
        ])
    );
}

#[test]
fn caller_role_profile_or_binding_changes_require_review_even_with_the_same_caller() {
    for (after, via) in [
        (
            SERVICE.replace("[licence-holder]", "[licence-holder, licence-officer]"),
            json!(["asCaller", "licences", "holder"]),
        ),
        (
            SERVICE.replace("path: project", "path: archive"),
            json!(["asCaller", "licences"]),
        ),
    ] {
        let result = host(REVIEW, pair("service.yaml", SERVICE, &after), true);
        assert_eq!(result["partial"], true, "{result}");
        assert_eq!(result["changes"], json!([]));
        assert_eq!(result["possible"], json!([{"label":"renew","via":via}]));
    }
}

#[test]
fn a_changed_action_permission_is_outside_the_record_comparison() {
    let before = renewal(SERVICE);
    let before = Snapshot {
        selection: "project/registry.yaml".into(),
        basis: Basis::Saved,
        ..before
    };
    let mut after = before.clone();
    after.basis = Basis::Review;
    let (start, end) = REGISTRY.rsplit_once("      actions:").unwrap();
    let (_, rest) = end.split_once("vocabularies:").unwrap();
    let changed = format!("{start}vocabularies:{rest}");
    after.files[1] = File::source("project/registry.yaml".into(), &changed, 1);
    let result = host(
        REVIEW,
        json!({"protocol":PROTOCOL, "before":before, "after":after}),
        true,
    );
    assert_eq!(result["partial"], true, "{result}");
    assert_eq!(result["changes"], json!([]));
}

#[test]
fn adding_a_page_role_changes_who_can_call_the_function() {
    let after = SERVICE.replace("roles: [holder]", "roles: [holder, officer]");
    let result = host(REVIEW, pair("service.yaml", SERVICE, &after), true);
    assert_eq!(result["changes"][0]["subject"], "caller");
    assert_eq!(result["changes"][0]["direction"], "widening");
    assert_eq!(result["possible"][0]["via"], json!(["page", "officer"]));
}

#[test]
fn service_removing_a_caller_product_is_narrowing() {
    let after = SERVICE.replace("    asCaller: [licences]\n", "");
    let result = host(REVIEW, pair("service.yaml", SERVICE, &after), true);
    assert_eq!(result["changes"][0]["label"], "renew");
    assert_eq!(result["changes"][0]["direction"], "narrowing");
    assert_eq!(result["changes"][0]["owner"], "service");
    assert_eq!(
        result["possible"],
        json!([{"label":"renew","via":["asCaller","licences"]}])
    );
}

#[test]
fn a_moved_casework_project_is_a_gap_whichever_way_the_function_names_it() {
    for (projects, product) in [
        ("north-office: {path: north}", "casework"),
        (
            "north-office: {path: north}, south-office: {path: south}",
            "north-office",
        ),
    ] {
        let service = format!(
            "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {{manifest: manifest.yaml, publicService: permits}}
products: {{casework: {{projects: {{{projects}}}}}}}
roles: {{clerk: {{actorKind: human, accessProfiles: {{{product}: [staff]}}}}}}
functions: {{inbox: {{asCaller: [{product}], callers: {{page: {{roles: [clerk]}}}}}}}}
"
        );
        let same = host(REVIEW, pair("service.yaml", &service, &service), true);
        assert_eq!(same["partial"], false, "{same}");
        let moved = service.replace("path: north}", "path: archive}");
        let result = host(REVIEW, pair("service.yaml", &service, &moved), true);
        assert_eq!(result["partial"], true, "{result}");
        assert_eq!(
            result["possible"],
            json!([{"label":"inbox","via":["asCaller",product]}])
        );
        let widened = service.replace("[staff]", "[staff, supervisor]");
        let result = host(REVIEW, pair("service.yaml", &service, &widened), true);
        assert_eq!(result["partial"], true, "{result}");
        assert_eq!(
            result["possible"],
            json!([{"label":"inbox","via":["asCaller",product,"clerk"]}])
        );
    }
}

#[test]
fn a_difference_the_record_comparison_does_not_cover_is_never_an_all_clear() {
    let source = include_str!("../../../products/breg/fixtures/authoring-display/registry.yaml");
    let (head, rest) = source.split_once("statisticalDatasets:\n").unwrap();
    let (_, tail) = rest.split_once("\nactions:\n").unwrap();
    let without_dataset = format!("{head}actions:\n{tail}").replace(
        "      datasets:
        - dataset: entry-counts
          operations: [publish, read-releases]
",
        "",
    );
    let replaced = |old: &str, new: &str| {
        assert_eq!(source.matches(old).count(), 1, "{old}");
        source.replace(old, new)
    };
    for (what, before, after) in [
        (
            "an added statistical dataset",
            without_dataset,
            source.to_owned(),
        ),
        (
            "a statistical disclosure rule",
            source.to_owned(),
            replaced("minimumCount: 5", "minimumCount: 10"),
        ),
        (
            "an event delivery",
            source.to_owned(),
            replaced("projection: [code]", "projection: [code, active]"),
        ),
        (
            "a Proposal hook",
            source.to_owned(),
            replaced(
                "destinationId: proposal-events",
                "destinationId: other-events",
            ),
        ),
    ] {
        let result = host(REVIEW, pair("registry.yaml", &before, &after), true);
        assert_eq!(result["changes"], json!([]), "{what} {result}");
        assert_eq!(result["partial"], true, "{what} {result}");
        assert_eq!(result["readable"], "unknown", "{what} {result}");
    }
}

#[test]
fn a_change_that_gives_nobody_access_leaves_the_review_complete() {
    let labelled = include_str!("../../../products/breg/fixtures/authoring-display/registry.yaml");
    let revised = include_str!(
        "../../../products/platform/examples/service-previews/dhis2-publisher/project/registry.yaml"
    );
    for (what, source, old, new) in [
        (
            "the source revision",
            revised,
            "sourceRevision: ",
            "sourceRevision: next-",
        ),
        (
            "the register version",
            labelled,
            "version: 0.1.0",
            "version: 0.2.0",
        ),
        (
            "the register name",
            labelled,
            "label: Labelled directory",
            "label: Office directory",
        ),
        (
            "a dataset description",
            labelled,
            "Entries maintained in the directory.",
            "Entries kept by the office.",
        ),
        (
            "a Record type name",
            labelled,
            "label: Directory entry",
            "label: Office entry",
        ),
        (
            "a field description",
            labelled,
            "The institution's reference for this entry.",
            "The number on the paper file.",
        ),
        (
            "a hook name",
            labelled,
            "label: Entry notification",
            "label: Entry message",
        ),
        (
            "a statistical dataset name",
            labelled,
            "label: Monthly entry counts",
            "label: Entries for each month",
        ),
        (
            "an Action name",
            labelled,
            "label: Register entry",
            "label: Add an entry",
        ),
        (
            "a Proposal hook description",
            labelled,
            "Announces a submitted entry proposal.",
            "Tells the office about a proposal.",
        ),
        (
            "an Action input name",
            labelled,
            "label: Entry reference",
            "label: Paper file number",
        ),
        (
            "an access profile name",
            labelled,
            "label: Directory editor",
            "label: Office editor",
        ),
    ] {
        assert_eq!(source.matches(old).count(), 1, "{what}");
        let after = source.replace(old, new);
        let result = host(REVIEW, pair("registry.yaml", source, &after), true);
        assert_eq!(result["changes"], json!([]), "{what} {result}");
        assert_eq!(result["partial"], false, "{what} {result}");
        assert_eq!(result["readable"], "unchanged", "{what} {result}");
    }
}

#[test]
fn removing_a_rule_that_withholds_records_is_a_gap() {
    macro_rules! restored {
        ($path:literal) => {
            (
                $path,
                include_str!(concat!(
                    "../../../products/breg/fixtures/restored-definitions/",
                    $path
                )),
            )
        };
    }
    let (path, source) = restored!("registry.yaml");
    let others = [
        restored!("modules/contact-priority/module.yaml"),
        restored!("modules/contact-priority/sql/contact-priority.sql"),
    ];
    let snapshot = |register: &str, basis| Snapshot {
        selection: path.into(),
        basis,
        files: std::iter::once((path, register))
            .chain(others)
            .map(|(path, text)| File::source(path.into(), text, 0))
            .collect(),
    };
    let (head, rest) = source.split_once("    disclosureConditions:\n").unwrap();
    let (_, tail) = rest.split_once("    constraints:\n").unwrap();
    let open = format!("{head}    constraints:\n{tail}");
    let result = host(
        REVIEW,
        json!({"protocol":PROTOCOL,"before":snapshot(source, Basis::Saved),
            "after":snapshot(&open, Basis::Review)}),
        true,
    );
    assert_eq!(result["changes"], json!([]), "{result}");
    assert_eq!(result["partial"], true, "{result}");
    assert_eq!(result["readable"], "unknown", "{result}");
}

#[test]
fn a_register_with_a_hook_script_or_an_evidence_contract_is_compiled() {
    macro_rules! evidence {
        ($path:literal) => {
            (
                $path,
                include_str!(concat!(
                    "../../../products/breg/acceptance/farmer-landholding-evidence/",
                    $path
                )),
            )
        };
    }
    let labelled = include_str!("../../../products/breg/fixtures/authoring-display/registry.yaml");
    let hooked = labelled.replace(
        "          type: url\n          destinationId: entry-events",
        "          type: rhai\n          script: hooks/created.rhai\n          abi: registry.hook-handler/v1",
    );
    assert_ne!(hooked, labelled);
    let hook = vec![
        ("registry.yaml", hooked.as_str()),
        (
            "hooks/created.rhai",
            "fn handle(ctx) { #{\"answer\": \"none\"} }",
        ),
    ];
    let contract = vec![
        evidence!("registry.yaml"),
        evidence!("scripts/register-landholding.rhai"),
        evidence!("scripts/check-procedure.rhai"),
        evidence!("evidence/farmer-contracts.json"),
    ];
    for mut files in [hook, contract] {
        let review = |files: &[(&str, &str)], ok| {
            let snapshot = |basis| Snapshot {
                selection: "registry.yaml".into(),
                basis,
                files: files
                    .iter()
                    .map(|(path, text)| File::source((*path).into(), text, 0))
                    .collect(),
            };
            host(
                REVIEW,
                json!({"protocol":PROTOCOL,"before":snapshot(Basis::Saved),
                    "after":snapshot(Basis::Review)}),
                ok,
            )
        };
        let result = review(&files, true);
        assert_eq!(result["partial"], false, "{result}");
        // The compiler needs the file, so its absence is no comparison.
        files.pop();
        assert_eq!(review(&files, false)["error"]["code"], "unavailable");
    }
}
