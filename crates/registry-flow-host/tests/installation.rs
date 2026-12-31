// SPDX-License-Identifier: Apache-2.0
//! Operator inputs must come from the trusted installation, including the
//! original provider identity. A draft can rename its local aliases.

use registry_flow::Kind;
use registry_flow_host::installation::{decode_export, Installation};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};

const READ: &[u8] =
    include_bytes!("../../../products/flow/examples/permit/contracts/providers/breg.events.json");
const OFFICE: &[u8] = include_bytes!(
    "../../../products/flow/examples/permit/contracts/providers/casework.municipal.json"
);
const PARTNER: &[u8] = include_bytes!(
    "../../../products/flow/examples/notify/contracts/providers/partner.local_office.json"
);

#[test]
fn export_is_bound_to_provider_identity_and_exact_installed_bytes() {
    let digest = sha256_uri(READ);
    let valid = decode_export(READ, "breg.events", &digest).unwrap();
    assert_eq!(valid.provider, "breg.events");
    assert!(decode_export(READ, "breg.forged", &digest).is_err());
    let mut changed = READ.to_vec();
    changed.push(b' ');
    assert!(decode_export(&changed, "breg.events", &digest).is_err());
    assert!(decode_export(OFFICE, "breg.events", &sha256_uri(OFFICE)).is_err());
}

fn install() -> Value {
    json!({
        "secretProviders":{"environment":{}},
        "providers":{"receiver":{
            "provider":"partner.local_office", "contractRef":"secret:env/OFFICE",
            "expectedDigest":sha256_uri(PARTNER), "endpoint":"http://127.0.0.1:8809",
            "audience":"urn:example:office",
            "operations":{"notify":{"profile":"notify","role":"address-notifier",
                "tokenRef":"secret:env/OFFICE_TOKEN","attemptTimeoutMilliseconds":2000}}
        }},
        "hooks":{}
    })
}

#[test]
fn recovery_and_identity_come_from_the_installed_operation() {
    let config: Installation = serde_json::from_value(install()).unwrap();
    let binding = config.binding("receiver.notify", PARTNER).unwrap();
    assert_eq!(binding.maximum_attempts, 3);
    assert_eq!(binding.retry_delay_seconds, 5);
    assert_eq!(binding.recovery_seconds, 3600);
    assert_eq!(binding.receipt_seconds, 86400);
    assert!(binding.business_uniqueness && binding.kind == Kind::Notification);
    assert_eq!(binding.destination, "partner.local_office");
    assert_eq!(binding.role, "address-notifier");
    assert_eq!(binding.audience, "urn:example:office");
    assert!(config.binding("receiver.remind", PARTNER).is_err());
    assert!(config.binding("receiver.notify", READ).is_err());
    assert!(config.binding("alias.notify", PARTNER).is_err());
}

#[test]
fn inline_tokens_and_unknown_authority_are_not_an_installation() {
    for (field, value) in [
        ("tokenRef", json!("inline-bearer")),
        ("token", json!("inline-bearer")),
        ("requestedActor", json!("clerk")),
        ("attemptTimeoutMilliseconds", json!(0)),
        ("businessUniqueness", json!(true)),
    ] {
        let mut document = install();
        document["providers"]["receiver"]["operations"]["notify"][field] = value;
        assert!(serde_json::from_value::<Installation>(document).is_err());
    }
}

#[test]
fn signed_submission_has_a_checked_data_minimal_project() {
    let project =
        registry_flow_core::load("../../products/flow/installed/conditional-submission").unwrap();
    let input = json!({"revision":3,"proposalId":"p-1","submissionVersion":1});
    let run = |input: &Value| {
        project
            .plan
            .advance("conditional_submit", input, &Default::default())
    };
    let progress = run(&input).unwrap();
    assert_eq!(progress.end.as_deref(), Some("received"));
    assert_eq!(progress.output, json!({}));
    assert!(progress.calls.is_empty());
    let mut changed = input;
    changed["file"] = json!("foreign-file");
    assert!(run(&changed).is_err());
}

#[test]
fn operator_can_project_exact_camel_case_fields() {
    let mut config = install();
    config["hooks"]["notify"] = json!({
        "provider":"source", "source":"residents", "eventType":"address_changed",
        "schema":"urn:example:change", "replaySeconds":3600,
        "objectType":"resident","hmacSha256KeyRef":"secret:env/EVENT_KEY",
        "projection":{"recordRef":"data.recordId","eventId":"id"}
    });
    let decoded = serde_json::from_value::<Installation>(config).unwrap();
    assert_eq!(decoded.hooks.values().next().unwrap().projection.len(), 2);
}

#[test]
fn a_signed_credential_requires_the_approved_product_profile_and_trigger() {
    use registry_platform_config::service_roles::decode_service_roles;
    let checked = registry_flow_core::load("../../products/flow/examples/notify").unwrap();
    let mut doc = install();
    let residents = include_bytes!(
        "../../../products/flow/examples/notify/contracts/providers/breg.residents.json"
    );
    doc["providers"]["source"] = json!({"provider":"breg.residents","contractRef":"secret:env/RESIDENTS","expectedDigest":sha256_uri(residents)});
    doc["hooks"]["notify"] = json!({
        "provider":"source", "source":"residents", "eventType":"address_changed",
        "schema":"urn:example:change", "replaySeconds":3600,
        "objectType":"resident","hmacSha256KeyRef":"secret:env/EVENT_KEY",
        "projection":{"recordRef":"data.recordId","eventId":"id"}
    });
    let roles = decode_service_roles("service.yaml", b"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n  address-notifier:\n    actorKind: service\n    accessProfiles: {partner: [notify]}\n").unwrap();
    let check = |v: Value| {
        serde_json::from_value::<Installation>(v)
            .unwrap()
            .validate_plan(&checked.plan, &roles)
    };
    check(doc.clone()).unwrap();
    for (pointer, replacement) in [
        ("/hooks/notify/provider", "receiver"),
        ("/hooks/notify/eventType", "address_deleted"),
        ("/providers/receiver/operations/notify/profile", "admin"),
        ("/providers/receiver/provider", "partner.another"),
        ("/providers/receiver/operations/notify/role", "unknown"),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(pointer).unwrap() = json!(replacement);
        assert!(check(bad).is_err());
    }
}

#[test]
fn explicit_empty_operation_ceiling_is_refused() {
    let mut doc = install();
    doc["providers"]["receiver"]["operations"] = json!({});
    assert!(serde_json::from_value::<Installation>(doc).is_err());
}

#[test]
fn the_authoring_catalogue_exposes_only_confirmed_grants_and_hook_versions() {
    use registry_platform_config::service_roles::decode_service_roles;
    let mut doc = install();
    doc["providers"]["register"] = json!({"provider":"breg.events","contractRef":"secret:env/REGISTER","expectedDigest":sha256_uri(READ)});
    doc["hooks"]["permit_issue"] = json!({
        "provider":"register", "source":"events", "eventType":"application_submitted",
        "schema":"urn:example:event", "replaySeconds":3600,
        "objectType":"application","hmacSha256KeyRef":"secret:env/EVENT_KEY",
        "projection":{"recordId":"data.recordId","revision":"revision"}
    });
    let roles=decode_service_roles("service.yaml", b"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n  address-notifier:\n    actorKind: service\n    accessProfiles: {partner: [notify]}\n").unwrap();
    let report = |v: Value| {
        serde_json::from_value::<Installation>(v)
            .unwrap()
            .catalogue(&roles, |provider| {
                Ok(if provider.provider.as_str() == "breg.events" {
                    READ.to_vec()
                } else {
                    PARTNER.to_vec()
                })
            })
    };
    assert_eq!(
        report(doc.clone()).unwrap(),
        json!({
            "providers":{"receiver":{"provider":"partner.local_office","expectedDigest":sha256_uri(PARTNER),
                "operations":{"notify":{"role":"address-notifier"}}},
                "register":{"provider":"breg.events","expectedDigest":sha256_uri(READ),"operations":{}}},
            "hooks":{"permit_issue":{"provider":"register","eventType":"application_submitted","version":"1"}}
        })
    );
    for (field, value) in [
        (
            "/providers/register/expectedDigest",
            json!(sha256_uri(PARTNER)),
        ),
        (
            "/providers/receiver/operations/notify/profile",
            json!("elevated"),
        ),
        (
            "/providers/receiver/operations/notify/role",
            json!("someone-else"),
        ),
        (
            "/hooks/permit_issue/eventType",
            json!("application_deleted"),
        ),
        ("/hooks/permit_issue/provider", json!("receiver")),
    ] {
        let mut wrong = doc.clone();
        *wrong.pointer_mut(field).unwrap() = value;
        assert!(report(wrong).is_err(), "{field}");
    }
}

#[test]
fn permit_publication_has_only_operator_bound_selectors_and_requires_revision_readback() {
    use registry_platform_config::service_roles::decode_service_roles;
    let mut config = install();
    config["publication"] = json!({
        "renderPackageDigest":sha256_uri(b"render"),"documentPolicy":{
            "id":"issued_certificates","version":"1","digest":sha256_uri(b"policy")},
        "custodian":"counter","contactsRef":"secret:env/CONTACTS","contactsDigest":sha256_uri(b"contacts"),
        "budgetSeconds":3600,"readers":{"counter":{"recipient":"first","contact":"ref-1"},
           "relief":{"recipient":"cover","contact":"ref-2"}}
    });
    let mut invalid = config.clone();
    invalid["publication"]["readers"]["counter"]["phone"] = json!("unauthorised");
    assert!(serde_json::from_value::<Installation>(invalid).is_err());
    for (issuer, accepted) in [("https://people.example.test", true), ("the city", false)] {
        let mut named = config.clone();
        named["publication"]["readers"]["counter"]["recipientSignInIssuer"] = json!(issuer);
        assert_eq!(
            serde_json::from_value::<Installation>(named).is_ok(),
            accepted
        );
    }
    config["providers"] = json!({"register":{"provider":"breg.events","contractRef":"secret:env/REGISTER",
        "endpoint":"http://127.0.0.1:44001","audience":"urn:breg",
        "expectedDigest":sha256_uri(READ),"operations":{"read":{"profile":"permit_review_attendance",
        "role":"permit-worker","tokenRef":"secret:env/READ_TOKEN","attemptTimeoutMilliseconds":2000}}}});
    let site = serde_json::from_value::<Installation>(config).unwrap();
    let report = |profiles: &str| {
        let role=format!("apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n  permit-worker:\n    actorKind: service\n    accessProfiles: {{breg: [{profiles}]}}\n");
        let roles = decode_service_roles("service.yaml", role.as_bytes()).unwrap();
        site.catalogue(&roles, |_| Ok(READ.to_vec()))
    };
    assert!(report("permit_review_attendance").is_err());
    let valid = report("permit_review_attendance, permit_readback").unwrap();
    assert!(valid.get("publication").is_none());
}

#[test]
fn an_installed_notification_cannot_advertise_a_simulated_refusal() {
    let mut document = install();
    document["capabilityVersion"] = json!(2);
    let mut export: Value = serde_json::from_slice(PARTNER).unwrap();
    export["capabilityVersion"] = json!(2);
    let variant = json!({"settings":{}, "notification":{}});
    let configure = |export: &Value, choices: Value| {
        let mut document = document.clone();
        let data = serde_json::to_vec(export).unwrap();
        document["providers"]["receiver"]["expectedDigest"] = json!(sha256_uri(&data));
        document["providers"]["receiver"]["operations"]["notify"]["variants"] = choices;
        (document, data)
    };
    let (missing, _) = configure(&export, json!([{"settings":{}}]));
    let error = serde_json::from_value::<Installation>(missing)
        .err()
        .unwrap();
    assert!(error.to_string().contains("exactly one component"));
    let parse = |export: &Value, choices: Value| {
        let (document, data) = configure(export, choices);
        let config: Installation = serde_json::from_value(document).unwrap();
        config.binding("receiver.notify", &data)
    };
    assert!(parse(&export, json!([variant])).is_err());
    export["operations"]["notify"][0]["outputs"]["status"]["codes"] = json!(["acknowledged"]);
    assert!(parse(&export, json!([variant])).is_ok());
    // An operator file cannot turn the existing notification protocol into
    // an owner that can atomically prevent a late commit.
    let mut extended = export.clone();
    extended["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha2");
    extended
        .as_object_mut()
        .unwrap()
        .remove("capabilityVersion");
    extended["operations"]["notify"][0]["recovery"]["settlement"] = json!("by-key");
    let bytes = serde_json::to_vec(&extended).unwrap();
    assert!(
        decode_export(&bytes, "partner.local_office", &sha256_uri(&bytes)).is_err(),
        "the check must refuse what the host cannot settle"
    );
    assert!(
        parse(&extended, json!([variant])).is_err(),
        "an unsupported settlement must fail before dispatch"
    );
    for variants in [
        json!([]),
        json!([variant, variant]),
        json!([{"settings":{"version":"2"},"notification":{}}]),
    ] {
        assert!(parse(&export, variants).is_err());
    }
    export["operations"]["notify"][0]["inputs"]["extra"] = json!({"type":"reference"});
    assert!(parse(&export, json!([variant])).is_err());
}

#[test]
fn the_host_accepts_work_with_settlement_and_rejects_undeclared_legacy_extensions() {
    let contract = include_bytes!(
        "../../../products/flow/examples/renewal/contracts/providers/casework.licensing.json"
    );
    let mut doc: Value = serde_json::from_slice(contract).unwrap();
    let decode = |doc: &Value| {
        let bytes = serde_json::to_vec(doc).unwrap();
        decode_export(&bytes, "casework.licensing", &sha256_uri(&bytes))
    };
    let recovery = &mut doc["operations"]["review"][0]["recovery"];
    recovery["settlement"] = json!("by-key");
    recovery["reconciliationIntervalSeconds"] = json!(30);
    assert!(decode(&doc).is_err(), "v1 must not claim work ID support");
    doc.as_object_mut().unwrap().remove("capabilityVersion");
    doc["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha2");
    let export = decode(&doc).unwrap();
    assert!(export.operations["review"][0].recovery.settlement.is_some());
    doc["operations"]["review"][0]["recovery"]
        .as_object_mut()
        .unwrap()
        .remove("settlement");
    assert!(decode(&doc).is_err());
}

#[test]
fn delivery_roles_match_identity_facts_without_changing_provider_pins() {
    use registry_flow_core::Index;
    use registry_platform_config::{
        identity_facts::{Admission, IdentityFacts},
        service_roles::decode_service_roles,
    };
    let project = registry_flow_core::load("../../products/flow/examples/documents").unwrap();
    let service = br#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter-intake: {actorKind: service, accessProfiles: {flow: [intake]}}
  certificate-worker:
    actorKind: service
    accessProfiles:
      casework: [producer]
      document-generation: [render]
      documents: [custodian-app]
      notifications: [case-notices]
"#;
    let roles = decode_service_roles("service.yaml", service).unwrap();
    let mut facts = Index::new();
    for (provider, product, profile, scope) in [
        (
            "casework.municipal",
            "casework",
            "producer",
            "casework:produce",
        ),
        (
            "render.certificates",
            "document-generation",
            "render",
            "document-generation:render",
        ),
        (
            "documents.municipal",
            "documents",
            "custodian-app",
            "documents:store",
        ),
        (
            "messaging.counter",
            "notifications",
            "case-notices",
            "notifications:send",
        ),
    ] {
        let mut entry = IdentityFacts::new(
            product,
            "https://issuer.example.test",
            "urn:example:counter",
            Admission::Clients(vec!["worker".into()]),
        );
        entry.access_profiles.push(
            serde_json::from_value(json!({
                "id": profile, "scopes": [scope], "actorKind": "service"
            }))
            .unwrap(),
        );
        facts.insert(provider.to_owned(), entry);
    }
    let authority = project
        .plan
        .service_authority("approve_document", &roles, "worker", &Index::new(), &facts)
        .unwrap();
    assert_eq!(
        authority.products["document-generation"].scopes,
        ["document-generation:render"]
    );
    assert_eq!(
        authority.products["notifications"].scopes,
        ["notifications:send"]
    );

    let mut config = install();
    config["providers"] = json!({});
    let mut exports = Index::new();
    for (alias, provider, operation, profile, bytes) in [
        ("renderer", "render.certificates", "render", "render", include_bytes!("../../../products/flow/examples/documents/contracts/providers/render.certificates.json").as_slice()),
        ("notices", "messaging.counter", "send", "case-notices", include_bytes!("../../../products/flow/examples/documents/contracts/providers/messaging.counter.json").as_slice()),
    ] {
        exports.insert(provider.to_owned(), bytes);
        config["providers"][alias] = json!({
            "provider":provider,"contractRef":"secret:env/EXPORT","expectedDigest":sha256_uri(bytes),
            "audience":format!("urn:example:{alias}"),
            "operations":{(operation):{"profile":profile,"role":"certificate-worker",
                "tokenRef":"secret:env/TOKEN","attemptTimeoutMilliseconds":2000}}
        });
    }
    let site = serde_json::from_value::<Installation>(config).unwrap();
    let catalogue = |roles: &registry_platform_config::service_roles::ServiceRoles| {
        site.catalogue(roles, |p| Ok(exports[p.provider.as_str()].to_vec()))
    };
    project.plan.check_roles(&roles).unwrap();
    let report = catalogue(&roles).unwrap();
    for (alias, id, product, retired) in [
        (
            "renderer",
            "render.certificates",
            "document-generation",
            "render",
        ),
        ("notices", "messaging.counter", "notifications", "messaging"),
    ] {
        assert_eq!(report["providers"][alias]["provider"], id);
        assert_eq!(
            report["providers"][alias]["expectedDigest"],
            sha256_uri(exports[id])
        );
        let mut wrong = roles.clone();
        let profiles = &mut wrong.get_mut("certificate-worker").unwrap().access_profiles;
        let grant = profiles.remove(product).unwrap();
        profiles.insert(retired.into(), grant);
        assert!(project.plan.check_roles(&wrong).is_err());
        assert!(catalogue(&wrong).is_err());
        let mut other = roles.clone();
        other
            .get_mut("certificate-worker")
            .unwrap()
            .access_profiles
            .insert(product.into(), vec!["other".into()]);
        assert!(catalogue(&other).is_err());
    }
}

#[test]
fn a_provider_is_held_to_the_profiles_of_its_own_register() {
    use registry_platform_config::service_roles::decode_service_roles;
    const RESIDENTS: &[u8] = include_bytes!(
        "../../../products/flow/examples/notify/contracts/providers/breg.residents.json"
    );
    let mut config = install();
    config["providers"] = json!({
        "breg":{"provider":"breg.residents","contractRef":"secret:env/RESIDENTS",
            "expectedDigest":sha256_uri(RESIDENTS)},
        "permits":{"provider":"breg.events","contractRef":"secret:env/PERMITS",
            "endpoint":"http://127.0.0.1:44001","audience":"urn:breg","expectedDigest":sha256_uri(READ),
            "operations":{"read":{"profile":"permit_review_attendance","role":"permit-worker",
                "tokenRef":"secret:env/READ_TOKEN","attemptTimeoutMilliseconds":2000}}}
    });
    let site = serde_json::from_value::<Installation>(config).unwrap();
    let approved = |profiles: Value| {
        let service = json!({
            "apiVersion":"id.registrystack.org/formats/rstack/service/v1alpha1","kind":"RStackService",
            "products":{"breg":{"projects":{"breg":{"path":"residents"},"permits":{"path":"permits"}}}},
            "roles":{"permit-worker":{"actorKind":"service","accessProfiles":profiles}}
        });
        let roles = decode_service_roles("service.yaml", service.to_string().as_bytes()).unwrap();
        site.catalogue(&roles, |provider| {
            Ok(if provider.provider.as_str() == "breg.events" {
                READ.to_vec()
            } else {
                RESIDENTS.to_vec()
            })
        })
        .is_ok()
    };
    let granted = ["permit_review_attendance", "permit_readback"];
    assert!(approved(json!({"permits": granted})));
    assert!(approved(json!({"breg": ["other"], "permits": granted})));
    assert!(!approved(json!({"breg": granted, "permits": ["other"]})));
    assert!(!approved(json!({ "breg": granted })));
}
