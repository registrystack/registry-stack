// SPDX-License-Identifier: Apache-2.0
use registry_flow_host::installation::Installation;
use registry_platform_config::{service_roles::decode_service_roles, sha256_uri};
use serde_json::{json, Value};

#[path = "fixtures/address.rs"]
mod address;

#[test]
fn an_event_and_its_consumer_need_a_hook_and_an_operation_grant() {
    let f = address_change();
    let (project, roles, site) = (f.project, f.roles, f.site);
    let check = |document: Value| {
        serde_json::from_value::<Installation>(document)
            .unwrap()
            .validate_plan(&project.plan, &roles)
    };
    check(site.clone()).unwrap();
    let mut missing = site.clone();
    missing["hooks"] = json!({});
    assert!(check(missing).is_err(), "missing hook");
    let mut missing = site;
    missing["providers"]["receiver"]
        .as_object_mut()
        .unwrap()
        .remove("operations");
    assert!(check(missing).is_err(), "missing operation");
}

use registry_flow::{Deployment, Error, InstalledPlan};
use registry_flow_core::{
    load, load_sources,
    target::{compare, read, Requirement, Status, Target},
    Project,
};
use registry_flow_host::installation::target::{snapshot, write_new, ExportError};
use registry_platform_config::service_roles::ServiceRoles;
use std::{collections::BTreeMap, fs};

fn service(name: &str, profiles: Value) -> ServiceRoles {
    let service = json!({"apiVersion":"id.registrystack.org/formats/rstack/service/v1alpha1","kind":"RStackService",
        "roles":{(name):{"actorKind":"service","accessProfiles":profiles},
            "counter":{"actorKind":"service","accessProfiles":{"flow":["intake"]}},
            "unrelated":{"actorKind":"service","accessProfiles":{"outside":["canary_hidden"]}}}});
    decode_service_roles("service.yaml", &serde_json::to_vec(&service).unwrap()).unwrap()
}

fn grant(profile: &str, role: &str) -> Value {
    json!({"role":role,"profile":profile,"tokenRef":"secret:env/CANARY_TOKEN","attemptTimeoutMilliseconds":5000})
}

fn provider(name: &str, raw: &[u8], grants: Value) -> Value {
    json!({"provider":name,"contractRef":"secret:env/CANARY_EXPORT","expectedDigest":sha256_uri(raw),
        "audience":"urn:example:CANARY","endpoint":"http://127.0.0.1:34567","operations":grants})
}

fn hook(event: &str, object: &str) -> Value {
    json!({"provider":"register","source":"urn:example:CANARY","eventType":event,"objectType":object,
        "schema":"urn:example:CANARY","replaySeconds":86400, "hmacSha256KeyRef":"secret:env/CANARY_KEY",
        "projection":{"recordId":"data.recordId","revision":"revision"}})
}

struct Fixture {
    project: Project,
    site: Value,
    roles: ServiceRoles,
    exports: BTreeMap<&'static str, &'static [u8]>,
}

impl Fixture {
    fn config(&self) -> Installation {
        serde_json::from_value(self.site.clone()).unwrap()
    }
    fn export(&self) -> Result<Target, ExportError> {
        snapshot(
            &self.config(),
            &self.roles,
            &sha256_uri(b"operator revision"),
            |p| Ok(self.exports[p.provider.as_str()].to_vec()),
        )
    }
    fn check(&self) -> registry_flow_core::target::Comparison {
        compare(
            Some(&self.project.plan),
            Some(&self.export().unwrap()),
            true,
        )
    }
    // Exercise the runtime's real package validation and binding checks.
    fn install(&self) -> Result<(), Error> {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("reviewed");
        let digest = self.project.build(&root).unwrap();
        let site = self.config();
        let mut deployment = Deployment {
            institution: "testing".into(),
            policy_revision: sha256_uri(b"operator revision"),
            roles: self.roles.clone(),
            bindings: BTreeMap::new(),
            providers: BTreeMap::new(),
            schedules: BTreeMap::new(),
            event_sources: BTreeMap::new(),
        };
        for (alias, provider) in &site.providers {
            deployment.providers.insert(
                provider.provider.to_string(),
                provider.expected_digest.to_string(),
            );
            for op in provider.operations.keys() {
                let key = format!("{alias}.{op}");
                let binding = site.binding(&key, self.exports[provider.provider.as_str()])?;
                deployment.bindings.insert(key, binding);
            }
        }
        for (id, hook) in &site.hooks {
            deployment
                .event_sources
                .insert(id.to_string(), hook.source.to_string());
        }
        let result = InstalledPlan::verify(&root, &digest, deployment)
            .and_then(|verified| site.validate_plan(verified.checked(), &self.roles));
        dir.close().unwrap();
        result
    }
}

fn address_change() -> Fixture {
    Fixture {
        project: load("tests/fixtures/address-change").unwrap(),
        site: address::install(),
        roles: service("address-notifier", json!({"breg":["notify"]})),
        exports: BTreeMap::from([
            ("breg.residents", address::SOURCE),
            ("breg.local_office", address::RECEIVER),
        ]),
    }
}

fn renewal() -> Fixture {
    const REGISTER: &[u8] = include_bytes!(
        "../../../products/flow/examples/renewal/contracts/providers/breg.licensing.json"
    );
    const OFFICE: &[u8] = include_bytes!(
        "../../../products/flow/examples/renewal/contracts/providers/casework.licensing.json"
    );
    let role = "licensing-worker";
    let record = json!({"recordType":"licence","route":"licences","dataset":"licensing"});
    let registry = "sha256:34b4616804fa2b5fb0c82a60afeba64ba8fa568504b4cedca189212c1e3e9eaa";
    let policy = json!({"id":"licence_renewal","version":"1","digest":"sha256:30fccadc1bb73fdd845753398e4530ddd23a1467313094c14b01983a2f41a4d7"});
    let issuer = "https://identity.licensing.example.test";
    let fields = [
        "registrationNumber",
        "category",
        "currentExpiry",
        "proposedExpiry",
    ];
    let mut read = grant("licensing_read", role);
    read["variants"] = json!([{"settings":{"projection":"renewal"},
        "register":{"source":"licensing","registryRevision":registry,
            "read":{"recordType":record["recordType"],"route":record["route"],"dataset":record["dataset"],
                "recordId":"recordId","revision":"revision","identity":"licence","status":"current",
                "fields":fields.iter().map(|k|(k,k)).collect::<BTreeMap<_,_>>(),"proposed":["proposedExpiry"],
                "filing":{"subject":"subject","initiator":"initiator","issuer":issuer,"principalClaim":"sub",
                    "issuerField":"submitterIssuer","claimField":"submitterClaim","subjectField":"submitterSubject",
                    "firstSubmittedAt":"firstSubmittedAt","subjectFields":fields}}}}]);
    let mut action = grant("licensing_write", role);
    action["variants"] = json!([{"settings":{"action":"renew_licence"},
        "register":{"source":"licensing","registryRevision":registry,"action":{"name":"renew_licence",
            "definitionRevision":"sha256:d8c5cbf86aa1644edb49d27457c0e18f6c5ccf8d9421dd472496f29617797f37",
            "inputs":{"licenceId":"licence","newExpiry":"newExpiry"},
            "targets":{"licenceId":{"recordType":"licence","route":"licences","dataset":"licensing","field":"currentExpiry"}},
            "effects":{"licence":{"recordType":"licence","target":"licenceId","recordId":"licence","revision":"revision"}},
            "approval":{"authority":"licensing","producer":"flow","subject":"subject","receipt":"approval",
                "target":"licenceId","policy":policy,"request":"approvalRequestId","result":"approvalResultId",
                "submission":"approvalSubmission","subjectFields":fields,"contextFields":["registrationNumber","currentExpiry"],
                "contextInputs":["newExpiry"]}}}}]);
    let mut review = grant("licensing_producer", role);
    review["variants"] = json!([{"settings":{"policy":"licence_renewal","version":"1","office":"licensing"},
        "human":{"producerId":"flow","source":"licensing","subjectType":"licence","policy":policy,"subject":"subject",
            "initiatorIssuer":issuer,"initiatorClaim":"sub",
            "display":{"registrationNumber":"registrationNumber","currentExpiry":"currentExpiry","newExpiry":"newExpiry"},
            "outcomes":{"renew":{"settlement":"approved","code":"approved"},"decline":{"settlement":"rejected","code":"rejected"}},
            "completedAt":"completedAt","receipt":"receipt","outcome":"outcome"}}]);
    let site = json!({"secretProviders":{"environment":{}},"workLimits":{"rows":100,"predicates":1000,"tables":4,"bytes":1048576},
        "providers":{
            "register":provider("breg.licensing",REGISTER,json!({"read":read,"action":action})),
            "offices":provider("casework.licensing",OFFICE,json!({"review":review}))},
        "hooks":{"renewal":hook("renewal_filed","licence")}
    });
    Fixture {
        project: load("../../products/flow/examples/renewal").unwrap(),
        site,
        roles: service(
            role,
            json!({"breg":["licensing_read","licensing_write"],"casework":["licensing_producer"]}),
        ),
        exports: BTreeMap::from([("breg.licensing", REGISTER), ("casework.licensing", OFFICE)]),
    }
}

#[test]
fn snapshots_match_two_independent_checked_packages_without_disclosing_operator_data() {
    for fixture in [address_change(), renewal()] {
        let site = fixture.config();
        let before = site
            .catalogue(&fixture.roles, |p| {
                Ok(fixture.exports[p.provider.as_str()].to_vec())
            })
            .unwrap();
        let target = fixture.export().unwrap();
        let bytes = serde_json::to_vec(&target).unwrap();
        assert_eq!(
            bytes,
            serde_json::to_vec(&fixture.export().unwrap()).unwrap()
        );
        let json = String::from_utf8(bytes.clone()).unwrap();
        for forbidden in [
            "CANARY",
            "secret:",
            "127.0.0.1",
            "https://",
            "canary_hidden",
            "unrelated",
            "profile",
            "initiatorClaim",
            "submitterSubject",
            "contactsRef",
            "licensing_read",
            "data.recordId",
        ] {
            assert!(!json.contains(forbidden), "unexpected {forbidden}");
        }
        let report = compare(
            Some(&fixture.project.plan),
            Some(&read(&bytes).unwrap()),
            true,
        );
        assert_eq!(report.status, Status::Match, "{report:?}");
        assert_eq!(
            report.installation_revision.unwrap().as_str(),
            sha256_uri(b"operator revision")
        );
        fixture.install().unwrap();
        let after = site
            .catalogue(&fixture.roles, |p| {
                Ok(fixture.exports[p.provider.as_str()].to_vec())
            })
            .unwrap();
        assert_eq!(before, after);
    }
}

#[test]
fn consistent_changes_to_aliases_and_process_names_are_supported_by_components() {
    let mut f = renewal();
    let mut files = f.project.sources().clone();
    for name in ["flow.yaml", "processes/service.bpmn"] {
        let txt = String::from_utf8(files.remove(name).unwrap())
            .unwrap()
            .replace("offices", "department")
            .replace("  renewal:", "  application:")
            .replace("process id=\"renewal\"", "process id=\"application\"");
        files.insert(name.into(), txt.into_bytes());
    }
    for (name, data) in &mut files {
        if name.starts_with("examples/") {
            let mut ex: Value = serde_json::from_slice(data).unwrap();
            ex["process"] = json!("application");
            *data = ex
                .to_string()
                .replace("offices.", "department.")
                .into_bytes();
        }
    }
    f.project = load_sources(files).unwrap();
    let old = f.site["providers"]
        .as_object_mut()
        .unwrap()
        .remove("offices")
        .unwrap();
    f.site["providers"]["department"] = old;
    let old = f.site["hooks"]
        .as_object_mut()
        .unwrap()
        .remove("renewal")
        .unwrap();
    f.site["hooks"]["application"] = old;
    assert_eq!(f.check().status, Status::Match);
    f.install().unwrap();
}

#[test]
fn missing_grants_and_simulation_only_choices_cannot_match() {
    let mut f = address_change();
    let mut target = serde_json::to_value(f.export().unwrap()).unwrap();
    target["providers"]["receiver"]["operations"]["notify"]["variants"][0]["handler"] =
        json!("simulation-only");
    let simulation = read(&serde_json::to_vec(&target).unwrap()).unwrap();
    let report = compare(Some(&f.project.plan), Some(&simulation), true);
    assert_eq!(report.status, Status::Mismatch);
    assert!(report
        .findings
        .iter()
        .any(|d| d.requirement == Requirement::Handler));
    f.site["providers"]["receiver"]["operations"]["notify"]
        .as_object_mut()
        .unwrap()
        .remove("variants");
    assert!(f.install().is_err());
    let mut f = renewal();
    f.site["providers"]["register"]["operations"]
        .as_object_mut()
        .unwrap()
        .remove("action");
    let report = f.check();
    assert!(report
        .findings
        .iter()
        .any(|d| d.requirement == Requirement::Operation
            && d.remedy.contains("support")
            && d.remedy.contains("grant")));
    assert!(f.install().is_err());
}

#[test]
fn export_refusals_identify_the_operator_setting_without_disclosing_its_value() {
    let mut f = renewal();
    let err = snapshot(&f.config(), &f.roles, &sha256_uri(b"site"), |_| {
        Err(Error::Unavailable)
    })
    .unwrap_err();
    assert_eq!(err.error, Error::Unavailable);
    assert!(err.diagnostic.path.ends_with("/contractRef"));
    f.site["providers"]["register"]["operations"]["read"]["profile"] = json!("forbidden");
    let err = f.export().unwrap_err();
    assert_eq!(err.error, Error::Denied);
    assert_eq!(
        err.diagnostic.path,
        "/providers/register/operations/read/profile"
    );
    assert!(!format!("{err:?}").contains("forbidden"));
    let mut f = renewal();
    f.site["providers"]["register"]["expectedDigest"] = json!(sha256_uri(b"stale"));
    let err = f.export().unwrap_err();
    assert_eq!(err.error, Error::Incompatible);
    assert_eq!(err.diagnostic.path, "/providers/register/expectedDigest");
    let mut f = renewal();
    f.site["providers"]["offices"]["operations"]["review"]["variants"][0]["human"]["policy"]
        ["digest"] = json!(sha256_uri(b"other"));
    assert_eq!(f.export().unwrap_err().error, Error::Incompatible);
}

#[test]
fn output_is_new_complete_private_and_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("target.json");
    let target = renewal().export().unwrap();
    write_new(&path, &target).unwrap();
    let initial = fs::read(&path).unwrap();
    assert_eq!(
        read(&initial).unwrap().installation_revision(),
        target.installation_revision()
    );
    let other = address_change().export().unwrap();
    assert_eq!(write_new(&path, &other).unwrap_err().error, Error::Conflict);
    assert_eq!(fs::read(&path).unwrap(), initial);
    assert!(write_new(&dir.path().join("absent/new.json"), &target).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        let link = dir.path().join("existing-link");
        symlink(&path, &link).unwrap();
        assert_eq!(write_new(&link, &other).unwrap_err().error, Error::Conflict);
        assert_eq!(fs::read(&path).unwrap(), initial);
    }
    dir.close().unwrap();
}

#[test]
fn a_denied_grant_cannot_probe_a_document_provider() {
    let mut f = renewal();
    f.site["providers"]["register"]["operations"]["read"]["profile"] = json!("forbidden");
    let error = snapshot(&f.config(), &f.roles, &sha256_uri(b"site"), |_| {
        panic!("a denied grant must fail before resolving documents")
    })
    .unwrap_err();
    assert_eq!(error.error, Error::Denied);
    assert_eq!(
        error.diagnostic.path,
        "/providers/register/operations/read/profile"
    );
}

#[test]
fn catalogue_option_exports_new_service_target_without_runtime_or_secrets() {
    catalogue_export(Some("development"));
}

#[test]
fn installed_posture_exports_an_https_catalogue_by_default() {
    catalogue_export(None);
}

fn isolated_host() -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_flow-host"));
    command.env_clear();
    // Keep the AWS-LC FIPS library available without inheriting operator inputs.
    #[cfg(target_os = "macos")]
    if let Some(path) = std::env::var_os("DYLD_FALLBACK_LIBRARY_PATH") {
        command.env("DYLD_FALLBACK_LIBRARY_PATH", path);
    }
    command
}

fn catalogue_export(posture: Option<&str>) {
    let f = renewal();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let site = root.join("installation.yaml");
    let service = root.join("service.yaml");
    let output = root.join("office.json");
    let mut config = f.site.clone();
    if posture.is_none() {
        config["providers"]["register"]["endpoint"] = json!("https://register.example.org");
    }
    config["apiVersion"] = json!("id.registrystack.org/formats/flow/installation/v1alpha2");
    config["kind"] = json!("FlowInstallation");
    let roles = json!({"apiVersion":"id.registrystack.org/formats/rstack/service/v1alpha1",
        "kind":"RStackService","roles":f.roles});
    fs::write(&service, serde_json::to_vec_pretty(&roles).unwrap()).unwrap();
    let mut command = isolated_host();
    if let Some(value) = posture {
        command.args(["--posture", value]);
    }
    command
        .arg("--installation")
        .arg(&site)
        .args(["catalogue", "--service"])
        .arg(&service);
    for (alias, provider) in config["providers"].as_object_mut().unwrap() {
        let name = format!("{}_EXPORT", alias.to_uppercase());
        provider["contractRef"] = json!(format!("secret:env/{name}"));
        let raw = f.exports[provider["provider"].as_str().unwrap()];
        command.env(name, std::str::from_utf8(raw).unwrap());
    }
    fs::write(&site, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let mut retired = config.clone();
    retired["apiVersion"] = json!("id.registrystack.org/formats/flow/installation/v1alpha1");
    fs::write(&site, serde_json::to_vec_pretty(&retired).unwrap()).unwrap();
    let refusal = command.output().unwrap();
    assert_eq!(refusal.status.code(), Some(1));
    assert!(refusal.stdout.is_empty());
    let problem: Value = serde_json::from_slice(&refusal.stderr).unwrap();
    assert_eq!(problem["diagnostic"]["code"], "config.retired-api-version");
    assert!(!problem.to_string().contains("CANARY"));
    fs::write(&site, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let ordinary = command.output().unwrap();
    assert!(
        ordinary.status.success(),
        "{}",
        String::from_utf8_lossy(&ordinary.stderr)
    );
    let expected = f
        .config()
        .catalogue(&f.roles, |p| Ok(f.exports[p.provider.as_str()].to_vec()))
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&ordinary.stdout).unwrap(),
        expected
    );
    command.arg("--for-check").arg(&output);
    let response = command.output().unwrap();
    assert!(
        response.status.success(),
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    let bytes = fs::read(&output).unwrap();
    let projection = read(&bytes).unwrap();
    assert_eq!(
        compare(Some(&f.project.plan), Some(&projection), true).status,
        Status::Match
    );
    for body in [&response.stdout, &response.stderr, &bytes] {
        let text = std::str::from_utf8(body).unwrap();
        for forbidden in [
            "secret:",
            "CANARY",
            "https:",
            "127.0.0.1",
            "profile",
            "licensing_read",
            "unrelated",
        ] {
            assert!(!text.contains(forbidden), "unsafe target field");
        }
    }
    assert!(!command.output().unwrap().status.success());
    assert_eq!(fs::read(&output).unwrap(), bytes);
    for (pointer, value, code) in [
        (
            "/apiVersion",
            json!("id.registrystack.org/formats/flow/installation/v1alpha1"),
            "config.retired-api-version",
        ),
        (
            "/providers/register/endpoint",
            json!("http://CANARY.invalid"),
            "flow.target.denied",
        ),
        (
            "/providers/register/operations/read/profile",
            json!("CANARY.invalid"),
            "flow.target.invalid",
        ),
        (
            "/providers/register/expectedDigest",
            json!("CANARY.invalid"),
            "flow.target.invalid",
        ),
        (
            "/hooks/renewal/predecessorField",
            json!("CANARY\ninvalid"),
            "flow.target.invalid",
        ),
        (
            "/providers/register/operations/read/profile",
            json!("not_allowed"),
            "flow.target.denied",
        ),
        (
            "/providers/register/expectedDigest",
            json!(sha256_uri(b"changed")),
            "flow.target.digest",
        ),
        (
            "/hooks/renewal/projection/recordId",
            json!("invalid.CANARY"),
            "flow.target.invalid",
        ),
    ] {
        let mut bad = config.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        bad.pointer_mut(parent).unwrap()[key] = value;
        fs::write(&site, serde_json::to_vec_pretty(&bad).unwrap()).unwrap();
        let response = command.output().unwrap();
        assert!(!response.status.success());
        assert!(response.stdout.is_empty());
        let err: Value = serde_json::from_slice(&response.stderr).unwrap();
        assert_eq!(err["path"], pointer, "{err}");
        assert_eq!(err["code"], code, "{err}");
        assert!(err["suggestedAction"].is_string());
        assert!(!err.to_string().contains("CANARY"));
        assert!(!err.to_string().contains("not_allowed"));
        assert_eq!(fs::read(&output).unwrap(), bytes);
    }
    dir.close().unwrap();
}

#[test]
fn checked_v2_providers_offer_call_and_wait_limits_to_the_same_runtime() {
    const OFFICE: &[u8] = include_bytes!(
        "../../../products/flow/examples/waiting-room/contracts/providers/desk.incoming.json"
    );
    let site = json!({"secretProviders":{"environment":{}},"workLimits":{"rows":100000,"predicates":1000000,"tables":100000,"bytes":67108864},
        "providers":{"office":{"provider":"desk.incoming","expectedDigest":sha256_uri(OFFICE),
            "contractRef":"secret:env/OFFICE"}},
        "hooks":{}});
    let fixture = Fixture {
        project: load("../../products/flow/examples/waiting-room").unwrap(),
        site,
        roles: service("intake", json!({"flow":["intake"]})),
        exports: BTreeMap::from([("desk.incoming", OFFICE)]),
    };
    let report = fixture.check();
    assert_eq!(report.status, Status::Match, "{report:?}");
    fixture.install().unwrap();
    let mut doc = serde_json::to_value(fixture.export().unwrap()).unwrap();
    assert!(doc["capabilities"]["controls"]
        .as_array()
        .unwrap()
        .contains(&json!("wait")));
    doc["capabilities"]["execution"]["maximumDepth"] = json!(1);
    let tiny = read(&serde_json::to_vec(&doc).unwrap()).unwrap();
    let denied = compare(Some(&fixture.project.plan), Some(&tiny), true);
    assert_eq!(denied.status, Status::Mismatch);
    assert!(denied.findings.iter().any(|f| f.field == "maximumDepth"));
}

#[test]
fn approved_service_and_owner_constraints_run_before_any_document_resolution() {
    let mut f = address_change();
    f.site["providers"]["receiver"]["operations"]["notify"]["profile"] = json!("unapproved");
    let refused = snapshot(&f.config(), &f.roles, &sha256_uri(b"operator"), |_| {
        panic!("unexpected lookup")
    })
    .unwrap_err();
    assert_eq!(refused.error, Error::Denied);
    assert_eq!(
        refused.diagnostic.path,
        "/providers/receiver/operations/notify/profile"
    );
}

#[test]
fn invalid_source_or_policy_cannot_advertise_a_match() {
    for (grant, setting, value, suffix) in [
        ("register/operations/read", "register/source", "other", ""),
        (
            "offices/operations/review",
            "human/policy/version",
            "2",
            "/variants",
        ),
        (
            "register/operations/action",
            "register/action/approval/policy/version",
            "2",
            "/variants",
        ),
    ] {
        let mut f = renewal();
        let field = format!("/providers/{grant}/variants/0/{setting}");
        *f.site.pointer_mut(&field).unwrap() = json!(value);
        let refused = f.export().expect_err(&field);
        assert_eq!(
            refused.diagnostic.path,
            format!("/providers/{grant}{suffix}"),
            "{field}"
        );
        assert_eq!(refused.error, Error::Incompatible);
        assert!(f.install().is_err());
    }
}

#[test]
fn incomplete_static_information_never_produces_a_match() {
    let mut f = renewal();
    f.site["providers"]["offices"]
        .as_object_mut()
        .unwrap()
        .remove("endpoint");
    let report = f.check();
    assert_eq!(report.status, Status::Unresolved);
    assert!(report
        .findings
        .iter()
        .any(|e| e.requirement == Requirement::Handler));
    f.site["providers"]["register"]["operations"]
        .as_object_mut()
        .unwrap()
        .remove("action");
    let report = f.check();
    assert_eq!(report.status, Status::Mismatch);
    assert!(report
        .findings
        .iter()
        .any(|e| e.status == Status::Unresolved));
}

#[test]
fn renewal_target_checks_the_external_predecessor_field() {
    let mut f = renewal();
    f.site["hooks"]["renewal"]["predecessorField"] = json!("prior");
    f.export().unwrap();
    f.site["hooks"]["renewal"]["predecessorField"] = json!("CANARY\ninvalid");
    assert!(serde_json::from_value::<Installation>(f.site).is_err());
}

#[test]
fn unsupported_hook_modes_fail_before_publication() {
    let mut f = address_change();
    f.site["hooks"]["notify"]["predecessorField"] = json!("prior");
    f.site["hooks"]["notify"]["actionId"] = json!("change");
    assert_eq!(
        f.export().unwrap_err().diagnostic.path,
        "/hooks/notify/predecessorField"
    );
    let mut f = renewal();
    f.site["hooks"]["renewal"]["projection"]["recordId"] = json!("data.invalid.CANARY");
    let err = f.export().unwrap_err();
    assert_eq!(err.diagnostic.path, "/hooks/renewal/projection/recordId");
    assert!(!format!("{err:?}").contains("CANARY"));
}

#[test]
fn the_approved_fixed_read_matches_without_disclosing_the_route() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("target.json");
    let installation = fs::canonicalize("../../products/flow/examples/installation-v2").unwrap();
    let response = isolated_host()
        .env("HOURS_EXPORT", include_str!("../../../products/flow/examples/district-hours/contracts/providers/partner.hours.json"))
        .args(["--posture", "development", "--installation"])
        .arg(installation.join("installation.yaml"))
        .args(["catalogue", "--service"])
        .arg(installation.join("service.yaml"))
        .arg("--for-check")
        .arg(&path).output().unwrap();
    assert!(
        response.status.success(),
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    let bytes = fs::read(&path).unwrap();
    dir.close().unwrap();
    let target = read(&bytes).unwrap();
    for field in ["172.29.183.3", "HOURS_EXPORT", "allowedPrivateCidrs"] {
        assert!(!std::str::from_utf8(&bytes).unwrap().contains(field));
    }
    let project = load("../../products/flow/examples/district-hours").unwrap();
    let report = compare(Some(&project.plan), Some(&target), true);
    assert_eq!(report.status, Status::Match, "{report:?}");
}

#[test]
fn operator_policy_controls_the_same_local_script_offline_and_at_activation() {
    const OFFICE: &[u8] = include_bytes!(
        "../../registry-flow-core/tests/script_task/contracts/providers/desk.attendance.json"
    );
    let mut f = Fixture {
        project: load("../registry-flow-core/tests/script_task").unwrap(),
        site: json!({"secretProviders":{"environment":{}},"workLimits":{"rows":100000,"predicates":1000000,"tables":100000,"bytes":67108864},
            "providers":{"office":{"provider":"desk.attendance","expectedDigest":sha256_uri(OFFICE),
                "contractRef":"secret:env/OFFICE"}},"hooks":{}}),
        roles: service("accounting", json!({"flow":["intake"]})),
        exports: BTreeMap::from([("desk.attendance", OFFICE)]),
    };
    for choice in [None, Some(false), Some(true)] {
        if let Some(allow) = choice {
            f.site["allowLocalScripts"] = json!(allow);
        }
        let report = f.check();
        if choice == Some(false) {
            assert_eq!(report.status, Status::Mismatch);
            assert!(report
                .findings
                .iter()
                .any(|f| f.field == "capabilities.controls.local-script"));
            assert!(f.install().is_err());
        } else {
            assert_eq!(report.status, Status::Match, "{report:?}");
            f.install().unwrap();
        }
    }
}

#[test]
fn snapshot_distinguishes_paused_and_ended_schedule_grants_from_a_missing_start() {
    let mut f = address_change();
    assert!(serde_json::to_value(f.export().unwrap())
        .unwrap()
        .pointer("/schedules/office_weekly")
        .is_none());
    for state in ["enabled", "paused", "retired"] {
        f.site["schedules"] = json!({"office_weekly":{"state":state}});
        assert_eq!(
            serde_json::to_value(f.export().unwrap()).unwrap()["schedules"]["office_weekly"],
            state
        );
    }
}

#[test]
fn preserve_operator_ceiling_in_the_same_target_used_by_the_installer() {
    let mut f = renewal();
    let pointer = "/providers/offices/operations/review/maximumConcurrent";
    assert!(serde_json::to_value(f.export().unwrap())
        .unwrap()
        .pointer(pointer)
        .is_none());
    f.site["providers"]["offices"]["operations"]["review"]["maximumConcurrent"] = json!(2);
    assert_eq!(
        serde_json::to_value(f.export().unwrap())
            .unwrap()
            .pointer(pointer),
        Some(&json!(2))
    );
    for n in [0, 257] {
        f.site["providers"]["offices"]["operations"]["review"]["maximumConcurrent"] = json!(n);
        assert!(serde_json::from_value::<Installation>(f.site.clone()).is_err());
    }
}

#[test]
fn the_catalogue_names_the_retired_provider_after_verifying_its_pin() {
    let mut f = address_change();
    let raw = std::str::from_utf8(address::RECEIVER)
        .unwrap()
        .replace("/v1alpha2", "/v1alpha1");
    let export = |f: &Fixture| {
        snapshot(
            &f.config(),
            &f.roles,
            &sha256_uri(b"operator"),
            |provider| {
                let id = provider.provider.as_str();
                Ok(if id == "breg.local_office" {
                    raw.as_bytes().to_vec()
                } else {
                    f.exports[id].to_vec()
                })
            },
        )
        .unwrap_err()
    };
    assert_eq!(
        export(&f).diagnostic.path,
        "/providers/receiver/expectedDigest"
    );
    f.site["providers"]["receiver"]["expectedDigest"] = json!(sha256_uri(raw.as_bytes()));
    let problem = export(&f).diagnostic;
    assert_eq!(problem.code, "config.retired-api-version");
    assert_eq!(problem.path, "/providers/receiver/contractRef");
    assert!(problem.suggested_action.contains("v1alpha2"));
}

#[test]
fn the_catalogue_explains_how_to_repin_a_corrected_provider_contract() {
    let mut f = address_change();
    let mut old: Value = serde_json::from_slice(address::RECEIVER).unwrap();
    old["capabilityVersion"] = json!(2);
    let bytes = serde_json::to_vec(&old).unwrap();
    f.site["providers"]["receiver"]["expectedDigest"] = json!(sha256_uri(&bytes));
    let failure = snapshot(
        &f.config(),
        &f.roles,
        &sha256_uri(b"operator"),
        |provider| {
            let id = provider.provider.as_str();
            Ok(if id == "breg.local_office" {
                bytes.clone()
            } else {
                f.exports[id].to_vec()
            })
        },
    )
    .unwrap_err();
    assert_eq!(failure.diagnostic.code, "config.removed-key");
    assert_eq!(failure.diagnostic.path, "/providers/receiver/contractRef");
    for word in ["capabilityVersion", "export", "digest"] {
        assert!(failure.diagnostic.suggested_action.contains(word));
    }
}
