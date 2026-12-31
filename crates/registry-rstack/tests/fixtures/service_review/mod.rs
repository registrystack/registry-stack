// SPDX-License-Identifier: Apache-2.0
//! Synthetic owner reports for review wiring projection and preflight refusals.

use super::executable::write_executable;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const SERVICE: &str = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
";
pub(super) const ALTERNATE_ISSUER: &str = "https://alternate-issuer.example.test";
const TOOL_VERSION: &str = "0.53.0-dev";
const CASEWORK_EXAMPLE: &str =
    include_str!("../../../../../products/casework/examples/canonical-review/casework.yaml");
const CASEWORK_SCHEMA: &str =
    include_str!("../../../../../products/casework/generated/project/project.schema.json");
const CASEWORK_PROJECT: FormatSpec<'static> = FormatSpec {
    kind: "CaseworkProject",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/casework/project/v1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

const BREG_TOOL: &str = r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == rstack-dev ]]; then
    # macOS strips DYLD_* when starting the system shell.
    if [[ -n "${REGISTRY_CARGO_RUNTIME_LIBRARY_PATH:-}" ]]; then
        export DYLD_FALLBACK_LIBRARY_PATH="$REGISTRY_CARGO_RUNTIME_LIBRARY_PATH"
    fi
    exec "$RSTACK_TEST_BREGCTL_HOST" "$@"
fi
printf '%s\n' "$3" >>"$0-calls"
case "$3" in
    check) cat -- "$(dirname -- "$0")/bregctl-check.json" ;;
    explain) cat -- "$5/explanation.json" ;;
    generate)
        mkdir -p -- "$7/generated/review-context-schemas"
        cp -- "$5/context-index.json" "$7/generated/review-context-schemas/index.json"
        cp -- "$5"/context-schemas/*.schema.json "$7/generated/review-context-schemas/"
        cat -- "$5/generation.json"
        ;;
    *) exit 2 ;;
esac
"#;

const CASEWORK_TOOL: &str = r#"#!/usr/bin/env bash
set -euo pipefail
case "$3" in
    explain) cat -- "$4/explanation.json" ;;
    check)
        if [[ $# == 4 ]]; then
            exec cat -- "$(dirname -- "$0")/caseworkctl-check.json"
        fi
        if [[ -f "$(dirname -- "$0")/require-closure" ]]; then
            [[ "$5" == --require-package-closure && "$6" == --posture && "$7" == production ]]
        else
            [[ "$5" == --review-package-provider ]]
        fi
        if [[ -f "$(dirname -- "$0")/native-package-check" ]]; then
            if [[ -n "${REGISTRY_CARGO_RUNTIME_LIBRARY_PATH:-}" ]]; then
                export DYLD_FALLBACK_LIBRARY_PATH="$REGISTRY_CARGO_RUNTIME_LIBRARY_PATH"
            fi
            exec "$RSTACK_TEST_CASEWORKCTL_HOST" "$@"
        fi
        cat -- "$4/package-check.json"
        ;;
    *) exit 2 ;;
esac
"#;

pub(super) struct ReviewFixture {
    directory: tempfile::TempDir,
}

impl ReviewFixture {
    pub(super) fn new(
        name: &str,
        authority: &str,
        action: &str,
        policy: &str,
        provider: &str,
        namespace: &str,
    ) -> Self {
        let fixture = Self {
            directory: tempfile::tempdir().unwrap(),
        };
        let root = fixture.root();
        fs::create_dir(root.join("registry")).unwrap();
        fs::create_dir(root.join("registry/context-schemas")).unwrap();
        fs::create_dir(root.join("casework")).unwrap();
        fs::write(
            root.join("service.yaml"),
            format!(
                "{SERVICE}products:\n  breg:\n    projects:\n      {name}: {{path: registry}}\n  casework: {{path: casework}}\n"
            ),
        )
        .unwrap();
        fs::write(
            root.join("registry/registry.yaml"),
            format!(
                "apiVersion: id.registrystack.org/formats/breg/project/v1\nkind: BRegProject\nreviewAuthorities:\n  {authority}: {{protocol: id.registrystack.org/protocols/review/v1}}\n"
            ),
        )
        .unwrap();
        fs::write(
            root.join("dev.yaml"),
            format!(
                "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\nkind: RStackDev\nissuer: https://issuer.example.test\naudiences: {{{name}: 'urn:synthetic:source', casework: 'urn:synthetic:review'}}\njourneyFile: dev-journeys.yaml\npeople: {{}}\nbindings:\n  bregReviewAuthority: {{producer: {name}-requester, identity: synthetic-producer}}\n  caseworkContextProvider: {{identity: synthetic-status}}\n"
            ),
        )
        .unwrap();

        let mut action_report = Self::action(action, authority, namespace, policy);
        if name == "workshop" {
            // This service pins a policy revision as well as a context contract.
            let review = &mut action_report["execution"]["proposal"]["review"];
            review["policy"]["version"] = json!("2");
            review["policy"]["digest"] = json!(Self::digest('8'));
        }
        let breg = json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport", "ok": true, "status": "complete",
            "command": "explain", "version": TOOL_VERSION, "revision": Self::digest('a'),
            "explanation": {
                "apiVersion": "id.registrystack.org/formats/breg/actions-explanation/v2",
                "kind": "BRegActionsExplanation",
                "reviewAuthorities": [Self::authority(authority)],
                "actions": [action_report],
            },
        });
        let generated = json!({
            "apiVersion": breg["apiVersion"], "kind": breg["kind"],
            "ok": true, "status": "complete", "command": "generate",
            "version": TOOL_VERSION, "revision": breg["revision"],
        });
        let contract = fixture.write_context_schema(name, action, namespace);
        fixture.write_json("registry/explanation.json", &breg);
        fixture.write_json("registry/generation.json", &generated);
        fixture.write_json(
            "registry/context-index.json",
            &json!({(action): Self::export(action, &contract)}),
        );
        let mut policy_report = Self::policy(policy, provider, contract);
        if name == "workshop" {
            policy_report["binding"]["version"] = json!("2");
            policy_report["binding"]["digest"] = json!(Self::digest('8'));
        }
        let producer = Self::producer(
            &format!("{name}-requester"),
            "https://issuer.example.test",
            "synthetic-producer",
            namespace,
            policy,
        );
        fixture.write_casework(json!({
            "apiVersion": "id.registrystack.org/formats/casework/report/v1",
            "kind": "CaseworkReport", "ok": true, "status": "complete", "command": "explain",
            "version": TOOL_VERSION,
            "reviewPolicies": [policy_report],
            "contextProviders": [Self::provider(provider, namespace, "source-slot")],
            "trustedProducers": [producer],
        }));
        for (file, script) in [("bregctl", BREG_TOOL), ("caseworkctl", CASEWORK_TOOL)] {
            let path = root.join(file);
            write_executable(&path, script, 0o700);
        }
        for (tool, report) in [
            ("bregctl", "registry/explanation.json"),
            ("caseworkctl", "casework/explanation.json"),
        ] {
            let mut accepted = fixture.read_json(report);
            accepted["command"] = json!("check");
            fixture.write_json(&format!("{tool}-check.json"), &accepted);
        }
        fixture
    }

    pub(super) fn root(&self) -> &Path {
        self.directory.path()
    }

    pub(super) fn run(&self, arguments: &[&str]) -> Output {
        self.command()
            .args(["service", "plan", "service.yaml", "--format", "json"])
            .args(arguments)
            .output()
            .unwrap()
    }

    /// Run a `service` command, such as `check`, for its JSON report.
    pub(super) fn run_service(&self, arguments: &[&str]) -> Output {
        self.command()
            .args(["--format", "json", "service", arguments[0], "service.yaml"])
            .args(&arguments[1..])
            .output()
            .unwrap()
    }

    pub(super) fn run_dev(&self, action: &str) -> Output {
        let host = Path::new(env!("CARGO_BIN_EXE_rstack")).with_file_name("bregctl");
        assert!(host.is_file(), "build the bregctl development host first");
        self.command()
            .args(["--format", "json", "dev", action, "."])
            .env_remove("REGISTRY_STACK_POSTURE")
            .env_remove("RSTACK_DEV_DATABASE_URL")
            .env_remove("RSTACK_DEV_DATABASE_CA")
            .env("RSTACK_TEST_BREGCTL_HOST", host)
            .env("RSTACK_DEV_STATE_DIR", self.root().join("runs"))
            .env("RSTACK_BREG_BIN", self.root().join("bregctl"))
            .env("RSTACK_CASEWORK_BIN", self.root().join("caseworkctl"))
            .output()
            .unwrap()
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
        command
            .current_dir(self.root())
            .args([
                "--install-root",
                "missing-install",
                "--bin-dir",
                "missing-bins",
            ])
            .env("RSTACK_BREGCTL_BIN", self.root().join("bregctl"))
            .env("RSTACK_CASEWORKCTL_BIN", self.root().join("caseworkctl"))
            .env(
                "RSTACK_TEST_CASEWORKCTL_HOST",
                Path::new(env!("CARGO_BIN_EXE_rstack")).with_file_name("caseworkctl"),
            );
        command
    }

    pub(super) fn set_producer_issuer(&self, issuer: &str) {
        let mut report: Value = serde_json::from_slice(
            &fs::read(self.root().join("casework/explanation.json")).unwrap(),
        )
        .unwrap();
        report["trustedProducers"][0]["issuer"] = json!(issuer);
        self.write_casework(report);
    }

    pub(super) fn add_alternate_producer(&self, policy: &str) {
        let mut casework: Value = serde_json::from_slice(
            &fs::read(self.root().join("casework/explanation.json")).unwrap(),
        )
        .unwrap();
        let namespace = if casework["reviewPolicies"][0]["binding"]["id"] == policy {
            // A producer for a current-source policy must admit its provider's namespace.
            casework["contextProviders"][0]["sourceNamespace"]
                .as_str()
                .unwrap()
        } else {
            casework["reviewPolicies"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "binding": {"id": policy, "version": "1", "digest": Self::digest('7')},
                    "purpose": "answer",
                    "context": {"mode": "submitted"},
                    "stages": [{"excludeInitiator": false}],
                }));
            "alternate-items"
        };
        let producer = Self::producer(
            "alternate-requester",
            ALTERNATE_ISSUER,
            "synthetic-alternate-producer",
            namespace,
            policy,
        );
        casework["trustedProducers"]
            .as_array_mut()
            .unwrap()
            .push(producer);
        self.write_casework(casework);
    }

    pub(super) fn contract(name: &str, action: &str, namespace: &str) -> Value {
        Self::context_schema(name, action, namespace).1
    }

    fn context_schema(name: &str, action: &str, namespace: &str) -> (Vec<u8>, Value) {
        let mut schema = Self::display_schema();
        let id = format!("urn:registry:breg:review-context:{name}:{action}:summary");
        schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
        schema["$id"] = json!(id);
        schema["x-registry-review-context"] = json!({
            "registryId": name, "actionId": action, "sourceNamespace": namespace,
            "contextId": "summary", "projection": {"summary": {"type": "input", "input": "summary"}},
            "bindings": {"summary": {"kind": "input"}}, "classifications": {"summary": "internal"}
        });
        let revision = sha256_uri(&canonicalize_json(&schema).unwrap());
        schema["x-registry-definition-revision"] = json!(revision);
        let bytes = canonicalize_json(&schema).unwrap();
        let contract = json!({"id": id, "revision": revision, "schemaDigest": sha256_uri(&bytes)});
        (bytes, contract)
    }

    fn write_context_schema(&self, name: &str, action: &str, namespace: &str) -> Value {
        let (bytes, contract) = Self::context_schema(name, action, namespace);
        self.replace_context_schema(action, &bytes, false);
        contract
    }

    pub(super) fn write_provider_description(
        &self,
        description: &str,
        name: &str,
        action: &str,
        namespace: &str,
    ) {
        let (bytes, contract) = Self::context_schema(name, action, namespace);
        let file = format!("casework/{description}");
        fs::create_dir_all(self.root().join(&file).parent().unwrap()).unwrap();
        self.write_json(
            &file,
            &json!({
                "apiVersion": "id.registrystack.org/formats/casework/breg-context-export/v1",
                "kind": "CaseworkBregContextExport", "sourceNamespace": namespace,
                "actionId": action, "contextId": "summary", "contract": contract,
                "schema": serde_json::from_slice::<Value>(&bytes).unwrap(),
                "schemaBytes": std::str::from_utf8(&bytes).unwrap(),
            }),
        );
    }

    pub(super) fn context_schema_bytes(&self, action: &str) -> Vec<u8> {
        fs::read(
            self.root()
                .join(format!("registry/context-schemas/{action}.schema.json")),
        )
        .unwrap()
    }

    pub(super) fn replace_context_schema(&self, action: &str, bytes: &[u8], update_pins: bool) {
        fs::write(
            self.root()
                .join(format!("registry/context-schemas/{action}.schema.json")),
            bytes,
        )
        .unwrap();
        if update_pins {
            let digest = json!(sha256_uri(bytes));
            let mut index = self.read_json("registry/context-index.json");
            index[action]["digest"] = digest.clone();
            self.write_json("registry/context-index.json", &index);
            let mut casework = self.read_json("casework/explanation.json");
            casework["reviewPolicies"][0]["context"]["contract"]["schemaDigest"] = digest;
            self.write_json("casework/explanation.json", &casework);
        }
    }

    pub(super) fn replace_context_index_path(&self, action: &str, path: &str) {
        let mut index = self.read_json("registry/context-index.json");
        index[action]["path"] = json!(path);
        self.write_json("registry/context-index.json", &index);
    }

    pub(super) fn replace_owner_output(&self, owner: &str, exit: u8, report: &Value) {
        let file = format!("{owner}-response.json");
        self.write_json(&file, report);
        fs::write(
            self.root().join(format!("{owner}ctl")),
            format!("#!/usr/bin/env bash\nset -euo pipefail\nif [[ $3 == check && $# == 4 ]]; then exec cat -- \"$0-check.json\"; fi\ncat -- \"$(dirname -- \"$0\")/{file}\"\nexit {exit}\n"),
        )
        .unwrap();
    }

    pub(super) fn add_withdrawal_export(&self, policy: &str) -> Value {
        let mut breg: Value = serde_json::from_slice(
            &fs::read(self.root().join("registry/explanation.json")).unwrap(),
        )
        .unwrap();
        breg["explanation"]["reviewAuthorities"]
            .as_array_mut()
            .unwrap()
            .push(Self::authority("adjudication"));
        breg["explanation"]["actions"]
            .as_array_mut()
            .unwrap()
            .push(Self::action(
                "withdraw-entry",
                "adjudication",
                "withdrawals",
                policy,
            ));
        self.write_json("registry/explanation.json", &breg);

        let contract = self.write_context_schema("withdrawals", "withdraw-entry", "withdrawals");
        let mut exports: Value = serde_json::from_slice(
            &fs::read(self.root().join("registry/context-index.json")).unwrap(),
        )
        .unwrap();
        exports["withdraw-entry"] = Self::export("withdraw-entry", &contract);
        self.write_json("registry/context-index.json", &exports);
        contract
    }

    pub(super) fn add_second_pair(&self, mut casework: Value) {
        let contract = self.add_withdrawal_export("withdrawal-check");
        casework["reviewPolicies"]
            .as_array_mut()
            .unwrap()
            .push(Self::policy(
                "withdrawal-check",
                "withdrawal-details",
                contract,
            ));
        casework["contextProviders"]
            .as_array_mut()
            .unwrap()
            .push(Self::provider(
                "withdrawal-details",
                "withdrawals",
                "withdrawals-slot",
            ));
        casework["trustedProducers"]
            .as_array_mut()
            .unwrap()
            .push(Self::producer(
                "withdrawal-requester",
                "https://issuer.example.test",
                "synthetic-withdrawal-producer",
                "withdrawals",
                "withdrawal-check",
            ));
        self.write_casework(casework);
    }

    /// Name the fixture's Casework project `north` and add another, `south`,
    /// which declares the policies, providers and producers of `report`.
    pub(super) fn add_office(&self, report: &Value) {
        let service = fs::read_to_string(self.root().join("service.yaml")).unwrap();
        fs::write(
            self.root().join("service.yaml"),
            service.replace(
                "casework: {path: casework}",
                "casework: {projects: {north: {path: casework}, south: {path: south}}}",
            ),
        )
        .unwrap();
        fs::create_dir_all(self.root().join("south")).unwrap();
        fs::write(self.root().join("south/casework.yaml"), "").unwrap();
        self.write_json("south/explanation.json", report);
        self.write_json(
            "south/package-check.json",
            &self.read_json("casework/package-check.json"),
        );
    }

    pub(super) fn write_json(&self, file: &str, value: &Value) {
        fs::write(self.root().join(file), serde_json::to_vec(value).unwrap()).unwrap();
        if file == "casework/explanation.json" {
            self.write_json("casework/package-check.json", &json!({
                "apiVersion": value["apiVersion"], "kind": value["kind"], "version": value["version"],
                "command": "check", "status": "complete", "ok": true,
                "posture": {"value": "production"},
                "policyBindings": [value["reviewPolicies"][0]["binding"]],
            }));
        }
    }

    pub(super) fn read_json(&self, file: &str) -> Value {
        serde_json::from_slice(&fs::read(self.root().join(file)).unwrap()).unwrap()
    }

    pub(super) fn write_casework(&self, mut report: Value) {
        let mut project = Reader::new("casework.yaml")
            .read(CASEWORK_EXAMPLE.as_bytes(), &Expect::one(&CASEWORK_PROJECT))
            .unwrap()
            .to_json_value();
        let submitted = project["reviewPolicies"]["decision"].clone();
        let mut current_source = project["reviewPolicies"]["facility-address-review"].clone();
        current_source["displaySchema"] = Self::display_schema();
        project["reviewPolicies"] = json!({});
        project["contextProviders"] = Self::authored_entries(&report["contextProviders"]);
        project["trustedProducers"] = Self::authored_entries(&report["trustedProducers"]);

        let producers = report["trustedProducers"].clone();
        for policy in report["reviewPolicies"].as_array_mut().unwrap() {
            let id = policy["binding"]["id"].as_str().unwrap();
            let mut authored = match policy["context"]["mode"].as_str().unwrap() {
                "current-source" => current_source.clone(),
                "submitted" => submitted.clone(),
                mode => panic!("unexpected Casework context mode {mode}"),
            };
            authored["version"] = policy["binding"]["version"].clone();
            authored["context"] = policy["context"].clone();
            let stage_template = authored["stages"][0].clone();
            authored["stages"] = Value::Array(
                policy["stages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .enumerate()
                    .map(|(index, stage)| {
                        let mut authored = stage_template.clone();
                        if index != 0 {
                            authored["id"] = json!(format!("stage-{index}"));
                        }
                        authored["excludeInitiator"] = stage["excludeInitiator"].clone();
                        authored
                    })
                    .collect(),
            );
            project["reviewPolicies"][id] = authored;

            let trusted: Vec<_> = producers
                .as_array()
                .unwrap()
                .iter()
                .filter(|producer| {
                    producer["reviewPolicies"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(id))
                })
                .cloned()
                .collect();
            if let Some(provider) = policy["context"]["provider"].as_str() {
                let declaration = &project["contextProviders"][provider];
                assert!(trusted.iter().all(|producer| producer["sourceNamespaces"]
                    .as_array()
                    .unwrap()
                    .contains(&declaration["sourceNamespace"])));
                let mut dependency = declaration.clone();
                dependency["id"] = json!(provider);
                // This fixture has no task templates or current-source routing.
                // The compiled policy retains only the capabilities it uses.
                dependency["capabilities"] = json!(["human-display", "service-status"]);
                dependency["serviceProfiles"] =
                    json!({"service-status": declaration["serviceProfiles"]["service-status"]});
                policy["dependencies"]["contextProvider"] = dependency;
            }
            policy["dependencies"]["trustedProducers"] = json!(trusted);
        }
        for producer in producers.as_array().unwrap() {
            for policy in producer["reviewPolicies"].as_array().unwrap() {
                assert!(project["reviewPolicies"][policy.as_str().unwrap()].is_object());
            }
        }
        let schema = serde_json::from_str(CASEWORK_SCHEMA).unwrap();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        if let Err(errors) = validator.validate(&project) {
            let errors: Vec<_> = errors.map(|error| error.to_string()).collect();
            panic!("invalid Casework fixture: {errors:?}");
        }
        fs::write(
            self.root().join("casework/casework.yaml"),
            serde_norway::to_string(&project).unwrap(),
        )
        .unwrap();
        self.write_json("casework/explanation.json", &report);
    }

    fn authored_entries(entries: &Value) -> Value {
        Value::Object(
            entries
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    let mut authored = entry.as_object().unwrap().clone();
                    let id = authored.remove("id").unwrap();
                    (id.as_str().unwrap().to_owned(), Value::Object(authored))
                })
                .collect(),
        )
    }

    fn display_schema() -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["summary"],
            "properties": {"summary": {"type": "string", "maxLength": 160}},
        })
    }

    fn digest(hex: char) -> String {
        format!("sha256:{}", hex.to_string().repeat(64))
    }

    fn authority(id: &str) -> Value {
        json!({"id": id, "protocol": "id.registrystack.org/protocols/review/v1"})
    }

    fn action(id: &str, authority: &str, source: &str, policy: &str) -> Value {
        json!({
            "id": id,
            "execution": {"mode": "proposal", "proposal": {
                "review": {"type": "required", "authority": authority, "source": source, "policy": {"id": policy}},
                "reviewContext": {"id": "summary", "fields": {"summary": {"type": "input", "input": "summary"}}},
                "permissions": [{"profileId": "submitter", "actorKind": "human", "operations": ["submit"]}],
            }},
        })
    }

    fn provider(id: &str, namespace: &str, deployment_ref: &str) -> Value {
        json!({
            "id": id, "sourceNamespace": namespace, "deploymentRef": deployment_ref,
            "capabilities": ["human-display", "service-status"],
            "serviceProfiles": {"service-status": "review-status"},
        })
    }

    fn producer(id: &str, issuer: &str, subject: &str, namespace: &str, policy: &str) -> Value {
        json!({
            "id": id, "issuer": issuer, "profile": "requester", "subject": subject,
            "sourceNamespaces": [namespace], "reviewPolicies": [policy],
            "retention": {"receiptRetentionDays": 30},
        })
    }

    fn policy(id: &str, provider: &str, contract: Value) -> Value {
        json!({
            "binding": {"id": id, "version": "1", "digest": Self::digest('9')},
            "purpose": "approval",
            "context": {"mode": "current-source", "provider": provider, "contract": contract},
            "stages": [{"excludeInitiator": false}],
            "dependencies": {"trustedProducers": []},
        })
    }

    fn export(action: &str, contract: &Value) -> Value {
        json!({
            "id": contract["id"], "revision": contract["revision"], "digest": contract["schemaDigest"],
            "path": format!("generated/review-context-schemas/{action}.schema.json"),
        })
    }
}
