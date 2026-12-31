// SPDX-License-Identifier: Apache-2.0
//! Exercise `provider refresh` through the public CLI with a controlled BReg
//! report and a hand-written project whose bytes must survive.
#![cfg(unix)]

#[path = "support/cli.rs"]
mod cli;

use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const PROVIDER: &str = "requests-context";
const ACTION: &str = "amend-entry";
const SCHEMA: &str = "schemas/amend-entry.schema.json";
const EXPORT: &str = "context-providers/requests-context.json";

fn text() -> Value {
    json!({"type":"string","maxLength":80})
}

/// A review-context schema in the shape BReg generates, for the given fields.
fn context_schema(fields: &Value, required: &[&str]) -> Value {
    with_revision(json!({
        "$id": "urn:registry:breg:review-context:example-register:amend-entry:entry-context",
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "properties": fields,
        "required": required,
        "x-registry-review-context": {
            "sourceNamespace": "example-register",
            "actionId": ACTION,
            "contextId": "entry-context",
        },
    }))
}

/// Give a schema the revision that BReg derives from everything else in it.
fn with_revision(mut schema: Value) -> Value {
    schema
        .as_object_mut()
        .unwrap()
        .remove("x-registry-definition-revision");
    let revision =
        sha256_uri(&registry_platform_canonical_json::canonicalize_json(&schema).unwrap());
    schema["x-registry-definition-revision"] = json!(revision);
    schema
}

fn contract(schema: &Value) -> Value {
    json!({
        "id": schema["$id"],
        "revision": schema["x-registry-definition-revision"],
        "schemaDigest": sha256_uri(&serde_json::to_vec(schema).unwrap()),
    })
}

fn retained_export(schema: &Value) -> Vec<u8> {
    serde_json::to_vec_pretty(&json!({
        "apiVersion": registry_casework_breg::DESCRIPTION_API_VERSION,
        "kind": registry_casework_breg::DESCRIPTION_KIND,
        "sourceNamespace": "example-register",
        "actionId": ACTION,
        "contextId": "entry-context",
        "contract": contract(schema),
        "schema": schema,
        "schemaBytes": serde_json::to_string(schema).unwrap(),
    }))
    .unwrap()
}

/// Comments, blank lines, quotes and flow style that a rewrite would lose.
fn policy_text(schema: &Value) -> String {
    let pins = contract(schema);
    format!(
        r#"# Written by hand. Keep this note.
apiVersion: id.registrystack.org/formats/casework/project/v1
kind: CaseworkProject
project: {{id: entry-reviews, version: "1"}}

accessProfiles:
  staff:   {{principalClaim: sub, requiredScopes: [casework:staff], actsAs: staff}}
  supervisor: {{principalClaim: sub, requiredScopes: [casework:supervisor], actsAs: supervisor}}
  administrator: {{principalClaim: sub, requiredScopes: [casework:admin], actsAs: administrator}}
  requester: {{principalClaim: sub, requiredScopes: [casework:request], actsAs: requester}}
queues:
  entries: {{label: "Entrées à vérifier"}}   # one team for now
contextProviders:
  {PROVIDER}:
    capabilities: [human-display, service-status]
    sourceNamespace: example-register
    deploymentRef: {PROVIDER}
    description: {EXPORT}
    serviceProfiles: {{service-status: status-reader}}
reviewPolicies:
  entry-review:
    version: "1"   # raise when reviewers see something else
    purpose: approval
    context:
      mode: current-source
      provider: {PROVIDER}
      contract:
        id: {id}   # the review context
        revision: '{revision}'
        # The digest of the schema file.
        schemaDigest: "{digest}"
    stages:
      - id: review
        queue: entries
        decidingProfiles: [staff]
        excludeInitiator: true
        requiredApprovals: 1
    retention: {{terminalRetentionDays: 30, accountabilityRetentionDays: 365}}
    displaySchema: {{$ref: {SCHEMA}}}
    outcomes:
      approved: {{label: Approve, settlement: approved, reasonRequired: false, publicReason: optional}}
      rejected: {{label: Reject, settlement: rejected, reasonRequired: true, publicReason: optional}}
trustedProducers:
  register:
    profile: requester
    issuer: https://identity.example.test
    subject: register-producer
    trustedInitiatorIssuer: https://identity.example.test
    trustedInitiatorPrincipalClaim: sub
    sourceNamespaces: [example-register]
    reviewPolicies: [entry-review]
    retention: {{receiptRetentionDays: 30}}
"#,
        id = pins["id"].as_str().unwrap(),
        revision = pins["revision"].as_str().unwrap(),
        digest = pins["schemaDigest"].as_str().unwrap(),
    )
}

struct Fixture {
    _temporary: tempfile::TempDir,
    root: PathBuf,
    project: PathBuf,
}

impl Fixture {
    /// A project that agrees with a register whose reviewers see `title` and
    /// the address of the entry.
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let project = root.join("review");
        for directory in ["review/schemas", "review/context-providers", "register"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        fs::write(project.join("NOTES.txt"), "not a package input\n").unwrap();
        let fixture = Self {
            _temporary: temporary,
            root,
            project,
        };
        let schema = Self::first_schema();
        fixture.show(&schema);
        fixture.write_bregctl();
        fixture.register(&schema, json!({"id":"entry-review"}), &["title", "address"]);
        fixture
    }

    /// Let the project show this schema, as an earlier refresh would.
    fn show(&self, schema: &Value) {
        fs::write(self.project.join("casework.yaml"), policy_text(schema)).unwrap();
        fs::write(
            self.project.join(SCHEMA),
            serde_json::to_vec(schema).unwrap(),
        )
        .unwrap();
        fs::write(self.project.join(EXPORT), retained_export(schema)).unwrap();
    }

    fn first_schema() -> Value {
        context_schema(
            &json!({"title": text(), "address": {"type":"object","additionalProperties":false,
                "required":["street"],"properties":{"street":text()}}}),
            &["title", "address"],
        )
    }

    /// The register replaces `title` by `summary` and adds the town.
    fn second_schema() -> Value {
        context_schema(
            &json!({"summary": text(), "address": {"type":"object","additionalProperties":false,
                "required":["street","town"],"properties":{"street":text(),"town":text()}}}),
            &["summary", "address"],
        )
    }

    fn write_bregctl(&self) {
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
root=$(dirname "$0")
case "$*" in
    --version) printf '%s\n' 'bregctl {}' ;;
    "--format json explain actions "*) cat "$root/actions.json" ;;
    "--format json generate schemas "*)
        output="${{@: -1}}/generated/review-context-schemas"
        mkdir -p "$output"
        cp "$root/index.json" "$root/amend-entry.schema.json" "$output/"
        printf '%s\n' '{{"ok":true}}' ;;
    *) exit 2 ;;
esac
"#,
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        // A child writes the script, so that no fork of a concurrent test can
        // hold it open for writing when it starts.
        let mut writer = Command::new("sh")
            .args(["-c", "cat > \"$1\" && chmod 700 \"$1\"", "sh"])
            .arg(self.root.join("bregctl"))
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(writer.wait().unwrap().success());
    }

    /// What the register's own tool reports about its reviewed Action.
    fn register(&self, schema: &Value, selection: Value, readable: &[&str]) {
        let pins = contract(schema);
        fs::write(
            self.root.join("amend-entry.schema.json"),
            serde_json::to_vec(schema).unwrap(),
        )
        .unwrap();
        fs::write(
            self.root.join("index.json"),
            json!({ACTION: {"id":pins["id"],"revision":pins["revision"],"digest":pins["schemaDigest"],
                "path":"generated/review-context-schemas/amend-entry.schema.json"}})
            .to_string(),
        )
        .unwrap();
        fs::write(
            self.root.join("actions.json"),
            json!({"ok":true,"explanation":{"registryId":"example-register","actions":[
                {"id":"close-entry","execution":{"mode":"immediate"}},
                {"id":ACTION,"execution":{"mode":"proposal","proposal":{
                    "review":{"type":"required","authority":"casework","policy":selection},
                    "reviewContext":{"id":"entry-context","fields":{}},
                    "permissions":[
                        {"profileId":"author","actorKind":"human","operations":["submit"],"readableContextFields":[]},
                        {"profileId":"reviewer","actorKind":"human","operations":["get-review-context"],"readableContextFields":readable},
                    ]}}}
            ]}})
            .to_string(),
        )
        .unwrap();
    }

    fn refresh(&self, extra: &[&str]) -> (i32, Value) {
        self.refresh_action(ACTION, extra)
    }

    fn refresh_action(&self, action: &str, extra: &[&str]) -> (i32, Value) {
        let bregctl = self.root.join("bregctl");
        let register = self.root.join("register");
        let mut arguments = vec![
            "--format",
            "json",
            "provider",
            "refresh",
            self.project.to_str().unwrap(),
            "--provider-id",
            PROVIDER,
            "--breg-project",
            register.to_str().unwrap(),
            "--action-id",
            action,
            "--bregctl-bin",
            bregctl.to_str().unwrap(),
        ];
        arguments.extend(extra);
        let output = cli::caseworkctl(&arguments);
        let report = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
        assert_published_report(&report);
        (output.status.code().unwrap(), report)
    }

    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fn visit(directory: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    visit(&path, files);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    files.insert(path, bytes);
                }
            }
        }
        let mut files = BTreeMap::new();
        visit(&self.project, &mut files);
        files
    }

    fn check(&self) -> Value {
        let output =
            cli::caseworkctl(&["--format", "json", "check", self.project.to_str().unwrap()]);
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn edit_policy(&self, edit: impl FnOnce(String) -> String) {
        let path = self.project.join("casework.yaml");
        let edited = edit(fs::read_to_string(&path).unwrap());
        fs::write(path, edited).unwrap();
    }
}

/// Hold a report to the schema that readers of caseworkctl get.
fn assert_published_report(report: &Value) {
    let schema = serde_json::from_str(include_str!(
        "../../../products/casework/contracts/cli/report.schema.json"
    ))
    .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let errors = match validator.validate(report) {
        Ok(()) => Vec::new(),
        Err(errors) => errors
            .map(|error| format!("{error} at {}", error.instance_path))
            .collect(),
    };
    assert!(errors.is_empty(), "{errors:?}\n{report}");
}

fn codes(report: &Value) -> Vec<&str> {
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|diagnostic| diagnostic["code"].as_str().unwrap())
        .collect()
}

#[test]
fn an_unchanged_register_is_in_agreement() {
    let fixture = Fixture::new();
    assert_eq!(fixture.check()["ok"], true, "{}", fixture.check());
    let before = fixture.files();
    let (exit, report) = fixture.refresh(&["--apply"]);
    assert_eq!(exit, 0, "{report}");
    assert_eq!(report["outcome"], "in-agreement", "{report}");
    assert_eq!(report["files"], json!([]));
    assert_eq!(report["diagnostics"], json!([]));
    assert_eq!(fixture.files(), before);
}

#[test]
fn a_preview_shows_the_change_and_an_apply_writes_only_that() {
    let fixture = Fixture::new();
    let schema = Fixture::second_schema();
    fixture.register(
        &schema,
        json!({"id":"entry-review"}),
        &["summary", "address"],
    );
    let before = fixture.files();
    let policy = fixture.project.join("casework.yaml");
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o640)).unwrap();

    let (exit, preview) = fixture.refresh(&[]);
    assert_eq!(exit, 0, "{preview}");
    assert_eq!(preview["command"], "provider-refresh");
    assert_eq!(preview["outcome"], "refresh-needed");
    let shown = &preview["policies"][0];
    assert_eq!(shown["policy"]["id"], "entry-review");
    assert_eq!(shown["fieldsGained"], json!(["address.town", "summary"]));
    assert_eq!(shown["fieldsLost"], json!(["title"]));
    assert_eq!(shown["fieldsChanged"], json!([]));
    assert_eq!(preview["files"], json!(["casework.yaml", EXPORT, SCHEMA]));
    assert_eq!(preview["sourceWrites"], false);
    assert_eq!(fixture.files(), before, "a preview writes nothing");
    let blocked = "Activating this package blocks the open reviews of these policies";
    let next = preview["next"].as_str().unwrap();
    assert!(next.contains(blocked), "{next}");

    let (exit, applied) = fixture.refresh(&["--apply"]);
    assert_eq!(exit, 0, "{applied}");
    assert_eq!(applied["outcome"], "refreshed");
    assert_eq!(applied["policies"], preview["policies"]);
    let next = applied["next"].as_str().unwrap();
    assert!(next.contains(blocked), "{next}");
    let mut expected = before;
    expected.insert(policy.clone(), policy_text(&schema).into_bytes());
    expected.insert(
        fixture.project.join(SCHEMA),
        serde_json::to_vec(&schema).unwrap(),
    );
    let after = fixture.files();
    let export: Value = serde_json::from_slice(&after[&fixture.project.join(EXPORT)]).unwrap();
    assert_eq!(
        export,
        serde_json::from_slice::<Value>(&retained_export(&schema)).unwrap()
    );
    expected.insert(
        fixture.project.join(EXPORT),
        after[&fixture.project.join(EXPORT)].clone(),
    );
    assert_eq!(after, expected, "every other byte stays");
    assert_eq!(
        fs::metadata(&policy).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let checked = fixture.check();
    assert_eq!(checked["ok"], true, "{checked}");
    assert_eq!(
        checked["policyBindings"][0],
        applied["policies"][0]["policy"]
    );

    let (exit, again) = fixture.refresh(&["--apply"]);
    assert_eq!(exit, 0, "{again}");
    assert_eq!(again["outcome"], "in-agreement");
    assert_eq!(again["files"], json!([]));
    assert!(!again["next"].as_str().unwrap().contains("blocks"));
    assert_eq!(fixture.files(), after);
}

#[test]
fn the_shortest_and_the_longest_policy_id_fit_the_published_report() {
    for id in ["r".to_owned(), format!("r{}", "_-9".repeat(21))] {
        let fixture = Fixture::new();
        fixture.edit_policy(|text| text.replace("entry-review", &id));
        fixture.edit_policy(|text| text.replace(&format!("{id}s,"), "entry-reviews,"));
        fixture.register(
            &Fixture::second_schema(),
            json!({"id": id}),
            &["summary", "address"],
        );
        let (exit, report) = fixture.refresh(&[]);
        assert_eq!(exit, 0, "{report}");
        assert_eq!(report["policies"][0]["policy"]["id"], json!(id));
    }
    let fixture = Fixture::new();
    fixture
        .edit_policy(|text| text.replace("  entry-review:\n", &format!("  {}:\n", "r".repeat(65))));
    let (exit, report) = fixture.refresh(&[]);
    assert_eq!(exit, 1, "{report}");
}

#[test]
fn a_kept_version_is_reported_with_a_suggestion() {
    let fixture = Fixture::new();
    fixture.register(
        &Fixture::second_schema(),
        json!({"id":"entry-review"}),
        &["summary", "address"],
    );
    let (_, report) = fixture.refresh(&[]);
    assert_eq!(
        codes(&report),
        ["casework.provider-refresh.version-unchanged"]
    );
    let warning = &report["diagnostics"][0];
    assert_eq!(warning["severity"], "warning");
    assert_eq!(warning["path"], "/reviewPolicies/entry-review/version");
    assert!(warning["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("\"2\""));

    fixture
        .edit_policy(|text| text.replace("version: \"1\"   # raise", "version: spring   # raise"));
    let (_, report) = fixture.refresh(&[]);
    let action = report["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap();
    assert!(action.contains("no earlier package used"), "{action}");
}

#[test]
fn an_exact_policy_selection_in_the_register_must_change_too() {
    let fixture = Fixture::new();
    let selected = fixture.check()["policyBindings"][0].clone();
    let schema = Fixture::second_schema();
    let readable = ["summary", "address"];
    fixture.register(&schema, selected, &readable);

    let (exit, applied) = fixture.refresh(&["--apply"]);
    assert_eq!(exit, 0, "{applied}");
    assert_eq!(
        codes(&applied),
        [
            "casework.provider-refresh.version-unchanged",
            "casework.provider-refresh.register-selection"
        ]
    );
    let refreshed = applied["policies"][0]["policy"].clone();
    let advice = applied["diagnostics"][1]["suggestedAction"]
        .as_str()
        .unwrap();
    assert!(advice.contains(refreshed["digest"].as_str().unwrap()));

    let (_, again) = fixture.refresh(&[]);
    assert_eq!(again["outcome"], "in-agreement");
    assert_eq!(
        codes(&again),
        ["casework.provider-refresh.register-selection"],
        "the register still names the earlier policy"
    );
    fixture.register(&schema, refreshed, &readable);
    let (_, settled) = fixture.refresh(&[]);
    assert_eq!(settled["diagnostics"], json!([]));
}

#[test]
fn a_changed_limit_is_neither_gained_nor_lost() {
    let fixture = Fixture::new();
    let mut schema = Fixture::first_schema();
    schema["properties"]["title"]["maxLength"] = json!(120);
    let schema = with_revision(schema);
    fixture.register(&schema, json!({"id":"entry-review"}), &["title", "address"]);
    let (_, report) = fixture.refresh(&[]);
    let shown = &report["policies"][0];
    assert_eq!(shown["fieldsGained"], json!([]));
    assert_eq!(shown["fieldsLost"], json!([]));
    assert_eq!(shown["fieldsChanged"], json!(["title"]));
}

/// The first schema, with what BReg reads into its two fields.
fn schema_with_meaning(projection: Value, bindings: Value, classifications: Value) -> Value {
    let mut schema = Fixture::first_schema();
    let context = &mut schema["x-registry-review-context"];
    context["projection"] = projection;
    context["bindings"] = bindings;
    context["classifications"] = classifications;
    with_revision(schema)
}

#[test]
fn a_field_that_keeps_its_shape_and_shows_something_else_counts_as_changed() {
    let projection = |field: &str| {
        json!({"title": {"type":"record","input":"entry","field":field},
            "address": {"type":"changes","recordType":"entry","fields":["street"]}})
    };
    let bindings = |field: &str, record_type: &str| {
        json!({"title": {"kind":"current-record","input":"entry","recordType":"entry","field":field},
            "address": {"kind":"frozen-changes","recordType":record_type,"fields":{}}})
    };
    let classes = |title: &str| json!({"title": title, "address": "internal"});
    let first = schema_with_meaning(
        projection("office"),
        bindings("office", "entry"),
        classes("internal"),
    );
    for (second, expected) in [
        (
            schema_with_meaning(
                projection("owner"),
                bindings("owner", "entry"),
                classes("internal"),
            ),
            "title",
        ),
        (
            schema_with_meaning(
                projection("office"),
                bindings("office", "person"),
                classes("internal"),
            ),
            "address",
        ),
        (
            schema_with_meaning(
                projection("office"),
                bindings("office", "entry"),
                classes("confidential"),
            ),
            "title",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.show(&first);
        fixture.register(&second, json!({"id":"entry-review"}), &["title", "address"]);
        let before = fixture.files();
        let (exit, report) = fixture.refresh(&[]);
        assert_eq!(exit, 0, "{report}");
        assert_eq!(report["outcome"], "refresh-needed");
        let shown = &report["policies"][0];
        assert_eq!(shown["fieldsGained"], json!([]));
        assert_eq!(shown["fieldsLost"], json!([]));
        assert_eq!(shown["fieldsChanged"], json!([expected]));
        assert_eq!(
            codes(&report),
            ["casework.provider-refresh.version-unchanged"]
        );
        assert_eq!(fixture.files(), before);
    }
}

#[test]
fn a_change_outside_the_fields_is_never_reported_as_no_change() {
    let fixture = Fixture::new();
    let mut schema = Fixture::first_schema();
    schema["x-registry-review-context"]["registryId"] = json!("another-register");
    let schema = with_revision(schema);
    fixture.register(&schema, json!({"id":"entry-review"}), &["title", "address"]);
    let (_, report) = fixture.refresh(&[]);
    assert_eq!(report["outcome"], "refresh-needed");
    assert_eq!(report["policies"][0]["fieldsChanged"], json!([]));
    assert_eq!(
        codes(&report),
        [
            "casework.provider-refresh.version-unchanged",
            "casework.provider-refresh.unlisted-difference",
        ]
    );
}

#[test]
fn a_field_that_stops_being_required_counts_as_changed() {
    let fixture = Fixture::new();
    let mut schema = Fixture::first_schema();
    schema["required"] = json!(["address"]);
    schema["properties"]["address"]["required"] = json!([]);
    let schema = with_revision(schema);
    fixture.register(&schema, json!({"id":"entry-review"}), &["title", "address"]);
    let (_, report) = fixture.refresh(&[]);
    let shown = &report["policies"][0];
    assert_eq!(shown["fieldsGained"], json!([]));
    assert_eq!(shown["fieldsLost"], json!([]));
    assert_eq!(shown["fieldsChanged"], json!(["address.street", "title"]));
}

#[test]
fn a_schema_file_that_another_policy_uses_is_never_rewritten() {
    // The same file under its own name, through a link, and with a second slash.
    let doubled = SCHEMA.replacen('/', "//", 1);
    for other_name in [SCHEMA, "schemas/paper-link.json", &doubled] {
        let fixture = Fixture::new();
        std::os::unix::fs::symlink(
            Path::new(SCHEMA).file_name().unwrap(),
            fixture.project.join("schemas/paper-link.json"),
        )
        .unwrap();
        fixture.edit_policy(|text| {
            let start = text.find("  entry-review:\n").unwrap();
            let end = text.find("trustedProducers:\n").unwrap();
            let pinned = text.find("    context:\n").unwrap();
            let stages = text.find("    stages:\n").unwrap();
            // The same policy with context that the requester submits.
            let paper = format!(
                "  paper-review:\n{}    context: {{mode: submitted}}\n{}",
                &text[start + "  entry-review:\n".len()..pinned],
                &text[stages..end],
            );
            let paper = paper.replace(&format!("$ref: {SCHEMA}"), &format!("$ref: {other_name}"));
            assert!(paper.contains(other_name), "{paper}");
            format!("{}{paper}{}", &text[..end], &text[end..]).replace(
                "reviewPolicies: [entry-review]",
                "reviewPolicies: [entry-review, paper-review]",
            )
        });
        assert_eq!(fixture.check()["ok"], true, "{}", fixture.check());
        let (exit, report) = fixture.refresh(&["--apply"]);
        assert_eq!((exit, &report["outcome"]), (0, &json!("in-agreement")));

        fixture.register(
            &Fixture::second_schema(),
            json!({"id":"entry-review"}),
            &["summary", "address"],
        );
        let before = fixture.files();
        for extra in [&[][..], &["--apply"]] {
            let (exit, report) = fixture.refresh(extra);
            assert_eq!(
                (exit, codes(&report)[0]),
                (1, "casework.provider-refresh.shared-schema"),
                "{report}"
            );
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(
                diagnostic["path"],
                "/reviewPolicies/paper-review/displaySchema"
            );
            let message = diagnostic["message"].as_str().unwrap();
            for name in ["entry-review", "paper-review", SCHEMA] {
                assert!(message.contains(name), "{message}");
            }
            assert_eq!(fixture.files(), before);
        }
    }
}

#[test]
fn a_field_that_no_reviewer_may_read_is_named() {
    let fixture = Fixture::new();
    fixture.register(
        &Fixture::second_schema(),
        json!({"id":"entry-review"}),
        &["title", "address"],
    );
    let (exit, report) = fixture.refresh(&[]);
    assert_eq!(exit, 0);
    assert_eq!(
        codes(&report)[1],
        "casework.provider-refresh.required-context-fields-unreadable"
    );
    let message = report["diagnostics"][1]["message"].as_str().unwrap();
    assert!(message.ends_with(": summary"), "{message}");
}

#[test]
fn a_task_template_that_reads_a_lost_field_stops_the_refresh() {
    let fixture = Fixture::new();
    fixture.edit_policy(|text| {
        text.replace(
            "capabilities: [human-display, service-status]",
            "capabilities: [human-display, service-status, task-grant-context]",
        )
        .replace(
            "{service-status: status-reader}",
            "{service-status: status-reader, task-grant-context: grant-reader}",
        ) + r#"teams:
  entry-team: {label: Entry team, serves: [entries], memberProfiles: [staff], supervisorProfiles: [supervisor]}
taskTemplates:
  look-up-title:
    version: "1"
    label: Look up the title
    eligibleTeams: [entry-team]
    eligibleProfiles: [staff]
    source: example-register
    reviewPolicies: [entry-review]
    agent: {issuer: https://identity.example.test, subject: lookup-agent}
    client: lookup-agent
    resource: https://register.example.test
    scopes: [register:read]
    purpose: entry.lookup
    bounds: {type: breg, permissions: [{collection: entries, operations: [get]}]}
    subjects: {title: title}
    lifetimeSeconds: 900
"#
    });
    assert_eq!(fixture.check()["ok"], true, "{}", fixture.check());
    fixture.register(
        &Fixture::second_schema(),
        json!({"id":"entry-review"}),
        &["summary", "address"],
    );
    let before = fixture.files();
    let (exit, report) = fixture.refresh(&["--apply"]);
    assert_eq!(exit, 1, "{report}");
    let diagnostic = &report["diagnostics"][0];
    assert!(
        diagnostic["path"]
            .as_str()
            .unwrap()
            .ends_with("/look-up-title/subjects/title"),
        "{report}"
    );
    assert_eq!(
        diagnostic["source"]["file"],
        fixture.project.join("casework.yaml").to_str().unwrap()
    );
    assert_eq!(fixture.files(), before);
}

#[test]
fn refusals_name_their_cause_and_write_nothing() {
    let schema = Fixture::second_schema();
    let selection = json!({"id":"entry-review"});

    let fixture = Fixture::new();
    fixture.register(&schema, selection.clone(), &["summary", "address"]);
    let before = fixture.files();
    let (exit, report) = fixture.refresh_action("close-entry", &["--apply"]);
    assert_eq!(
        (exit, codes(&report)[0]),
        (1, "casework.provider-refresh.action-not-reviewed")
    );
    assert_eq!(fixture.files(), before);

    // The register belongs to another source.
    let actions = fs::read_to_string(fixture.root.join("actions.json")).unwrap();
    fs::write(
        fixture.root.join("actions.json"),
        actions.replace("example-register", "other-register"),
    )
    .unwrap();
    let (exit, report) = fixture.refresh(&["--apply"]);
    assert_eq!(
        (exit, codes(&report)[0]),
        (1, "casework.provider-refresh.source-differs")
    );
    assert_eq!(fixture.files(), before);

    // The provider serves another Action than the one named.
    fs::write(
        fixture.root.join("actions.json"),
        actions.replace(ACTION, "archive-entry"),
    )
    .unwrap();
    let mut other = schema.clone();
    other["x-registry-review-context"]["actionId"] = json!("archive-entry");
    let other = with_revision(other);
    let pins = contract(&other);
    fs::write(
        fixture.root.join("index.json"),
        json!({"archive-entry": {"id":pins["id"],"revision":pins["revision"],"digest":pins["schemaDigest"],
            "path":"generated/review-context-schemas/amend-entry.schema.json"}})
        .to_string(),
    )
    .unwrap();
    fs::write(
        fixture.root.join("amend-entry.schema.json"),
        serde_json::to_vec(&other).unwrap(),
    )
    .unwrap();
    let (exit, report) = fixture.refresh_action("archive-entry", &["--apply"]);
    assert_eq!(
        (exit, codes(&report)[0]),
        (1, "casework.provider-refresh.action-differs"),
        "{report}"
    );
    assert_eq!(fixture.files(), before);

    // An inline schema is the author's own text.
    let fixture = Fixture::new();
    let first = Fixture::first_schema();
    let canonical = registry_platform_canonical_json::canonicalize_json(&first).unwrap();
    fixture.edit_policy(|text| {
        text.replace(
            &format!("{{$ref: {SCHEMA}}}"),
            std::str::from_utf8(&canonical).unwrap(),
        )
        .replace(
            contract(&first)["schemaDigest"].as_str().unwrap(),
            &sha256_uri(&canonical),
        )
    });
    fixture.register(&schema, selection, &["summary", "address"]);
    let before = fixture.files();
    let (exit, report) = fixture.refresh(&["--apply"]);
    assert_eq!(
        (exit, codes(&report)[0]),
        (1, "casework.provider-refresh.inline-display-schema"),
        "{report}"
    );
    assert_eq!(fixture.files(), before);
}

#[test]
fn an_unreadable_retained_export_is_replaced() {
    let fixture = Fixture::new();
    fs::write(fixture.project.join(EXPORT), "{}").unwrap();
    let (exit, report) = fixture.refresh(&["--apply"]);
    assert_eq!(exit, 0, "{report}");
    assert_eq!(report["outcome"], "refreshed");
    assert_eq!(report["files"], json!([EXPORT]));
    assert_eq!(
        report["diagnostics"],
        json!([]),
        "the policy did not change"
    );
    assert_eq!(fixture.check()["ok"], true);
}
