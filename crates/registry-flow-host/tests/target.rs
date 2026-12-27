// SPDX-License-Identifier: Apache-2.0
use registry_flow_host::installation::Installation;
use registry_platform_config::{service_roles::decode_service_roles, sha256_uri};
use serde_json::{json, Value};

#[test]
fn an_event_and_its_consumer_need_a_hook_and_an_operation_grant() {
    let project = registry_flow_core::load("../../products/flow/examples/notify").unwrap();
    let roles = decode_service_roles(
        "service.yaml",
        br#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  address-notifier:
    actorKind: service
    accessProfiles: {partner: [notify]}
"#,
    )
    .unwrap();
    let source = include_bytes!(
        "../../../products/flow/examples/notify/contracts/providers/breg.residents.json"
    );
    let receiver = include_bytes!(
        "../../../products/flow/examples/notify/contracts/providers/partner.local_office.json"
    );
    let site = json!({
        "secretProviders":{"environment":{}},
        "providers":{
            "source":{"provider":"breg.residents","contractRef":"secret:env/RESIDENTS","expectedDigest":sha256_uri(source)},
            "receiver":{"provider":"partner.local_office","contractRef":"secret:env/OFFICE",
                "expectedDigest":sha256_uri(receiver),"endpoint":"http://127.0.0.1:8809","audience":"urn:example:office",
                "operations":{"notify":{"profile":"notify","role":"address-notifier",
                    "tokenRef":"secret:env/OFFICE_TOKEN","attemptTimeoutMilliseconds":2000}}}},
        "hooks":{"notify":{"provider":"source","source":"residents","eventType":"address_changed",
            "schema":"urn:example:change","replaySeconds":3600,"objectType":"resident",
            "hmacSha256KeyRef":"secret:env/EVENT_KEY","projection":{"recordRef":"data.recordId","eventId":"id"}}}
    });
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
use std::{collections::BTreeMap, fs, path::PathBuf};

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
fn temp() -> PathBuf {
    let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&path).unwrap();
    path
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
        let dir = temp();
        let root = dir.join("reviewed");
        let digest = self.project.build(&root).unwrap();
        let site = self.config();
        let mut deployment = Deployment {
            institution: "testing".into(),
            policy_revision: sha256_uri(b"operator revision"),
            roles: self.roles.clone(),
            bindings: BTreeMap::new(),
            providers: BTreeMap::new(),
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
        fs::remove_dir_all(dir).unwrap();
        result
    }
}

fn permit() -> Fixture {
    const REGISTER: &[u8] = include_bytes!(
        "../../../products/flow/examples/permit/contracts/providers/breg.events.json"
    );
    const OFFICE: &[u8] = include_bytes!(
        "../../../products/flow/examples/permit/contracts/providers/casework.municipal.json"
    );
    let role = "permit-worker";
    let site = json!({"secretProviders":{"environment":{}},
        "providers":{
            "register":provider("breg.events",REGISTER,json!({"read":grant("permit_review",role),"action":grant("permit_issuer",role)})),
            "offices":provider("casework.municipal",OFFICE,json!({"review":grant("producer",role)}))},
        "hooks":{"permit_issue":hook("application_submitted","application")},
        "permit":{"producerId":"registry","source":"events","recordType":"application","recordRoute":"applications",
            "initiatorIssuer":"https://identity.example.test","initiatorClaim":"sub",
            "policy":{"id":"street_event","version":"1","digest":"sha256:3067e92c531d802f720cc874a8e503bb8db7f2ec2f2f14ea6f135a7c2979cfd8"}}
    });
    Fixture {
        project: load("../../products/flow/examples/permit").unwrap(),
        site,
        roles: service(
            role,
            json!({"breg":["permit_review","permit_issuer"],"casework":["producer"]}),
        ),
        exports: BTreeMap::from([("breg.events", REGISTER), ("casework.municipal", OFFICE)]),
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
    let registry = "sha256:446aaf8c4f2da27f0263ab3214d4046353d67690dcf57ca44c6a58d7f9df1cb3";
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
    let site = json!({"secretProviders":{"environment":{}},"capabilityVersion":2,
        "workLimits":{"rows":100,"predicates":1000,"tables":4,"bytes":1048576},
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
    for fixture in [permit(), renewal()] {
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
    let mut f = permit();
    f.site.as_object_mut().unwrap().remove("permit");
    let report = f.check();
    assert_eq!(report.status, Status::Mismatch);
    assert!(report
        .findings
        .iter()
        .any(|d| d.requirement == Requirement::Handler));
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
    let dir = temp();
    let path = dir.join("target.json");
    let target = renewal().export().unwrap();
    write_new(&path, &target).unwrap();
    let initial = fs::read(&path).unwrap();
    assert_eq!(
        read(&initial).unwrap().installation_revision(),
        target.installation_revision()
    );
    let other = permit().export().unwrap();
    assert_eq!(write_new(&path, &other).unwrap_err().error, Error::Conflict);
    assert_eq!(fs::read(&path).unwrap(), initial);
    assert!(write_new(&dir.join("absent/new.json"), &target).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        let link = dir.join("existing-link");
        symlink(&path, &link).unwrap();
        assert_eq!(write_new(&link, &other).unwrap_err().error, Error::Conflict);
        assert_eq!(fs::read(&path).unwrap(), initial);
    }
    fs::remove_dir_all(dir).unwrap();
}

// The package is valid for offline simulation, but this reviewed handler
// cannot choose a single receipt when two reads precede the write.
#[test]
fn rereading_on_the_approved_path_is_not_a_supported_sequence() {
    let mut fixture = permit();
    let mut files = fixture.project.sources().clone();
    let key = "processes/issue.bpmn";
    let xml = String::from_utf8(files.remove(key).unwrap()).unwrap();
    let read = xml[xml.find("<serviceTask").unwrap()..xml.find("<businessRuleTask").unwrap()]
        .replace("id=\"read\"", "id=\"again\"")
        .replace("id=\"submitted\"", "id=\"fresh\"");
    let xml = xml.replace("targetRef=\"issue\"", "targetRef=\"again\"").replace("</process>", &format!(r#"
        {read}
        <sequenceFlow id="check" sourceRef="again" targetRef="fresh"/>
        <sequenceFlow id="still_current" sourceRef="fresh" targetRef="issue">
          <conditionExpression xsi:type="bpmn:tFormalExpression">again.status = "current"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="late_change" sourceRef="fresh" targetRef="replaced">
          <conditionExpression xsi:type="bpmn:tFormalExpression">again.status = "superseded"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="late_withdrawal" sourceRef="fresh" targetRef="withdrawals">
          <conditionExpression xsi:type="bpmn:tFormalExpression">again.status = "withdrawn"</conditionExpression>
        </sequenceFlow>
      </process>"#));
    files.insert(key.into(), xml.into_bytes());
    let example = files.get_mut("examples/approved.json").unwrap();
    let mut content: Value = serde_json::from_slice(example).unwrap();
    content["responses"]["again"] = content["responses"]["read"].clone();
    let calls = content["expect"]["calls"].as_array_mut().unwrap();
    let mut repeated = calls[0].clone();
    repeated["step"] = json!("again");
    calls.insert(2, repeated);
    *example = serde_json::to_vec(&content).unwrap();
    fixture.project = load_sources(files).unwrap();
    let report = fixture.check();
    assert!(report
        .findings
        .iter()
        .any(|f| f.requirement == Requirement::Sequence && f.step.as_deref() == Some("issue")));
    assert_eq!(fixture.install(), Err(Error::Incompatible));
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
