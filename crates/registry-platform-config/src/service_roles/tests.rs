use super::*;
use crate::identity_facts::Admission;

const HEADER: &str =
    "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\n";

fn roles(body: &str) -> Result<ServiceRoles, Report> {
    decode_service_roles("service.yaml", format!("{HEADER}{body}").as_bytes())
}

#[test]
fn rejects_unknown_service_members_and_requires_roles_when_resolving() {
    let report = roles("rolez: {}\n").unwrap_err();
    let [diagnostic] = report.diagnostics() else {
        panic!("expected exactly one diagnostic: {report}");
    };
    assert_eq!(diagnostic.code, "config.unknown-key");
    assert_eq!(diagnostic.path, "/rolez");
    assert_eq!(diagnostic.source.as_ref().unwrap().line, Some(3));

    let report = roles("x-note: ignored\n").unwrap_err();
    let [diagnostic] = report.diagnostics() else {
        panic!("expected exactly one diagnostic: {report}");
    };
    assert_eq!(diagnostic.code, "config.unknown-key");
    assert_eq!(diagnostic.path, "/x-note");
    assert_eq!(
        diagnostic.suggested_action,
        "Remove the key, and write the note as a comment."
    );

    let report = roles("").unwrap_err();
    assert_eq!(report.diagnostics()[0].code, "config.missing-key");
    assert_eq!(report.diagnostics()[0].path, "/roles");
}

#[test]
fn recognizes_the_service_compilers_inventory_keys() {
    let decoded = roles(
        "service: {}\nproducts: {}\nui: {}\nfunctions: {}\nconnections: {ledger: {kind: postgres}}\nstore: {collections: [leases]}\nsession: config.yaml\nroles: {reader: {actorKind: human, accessProfiles: {breg: [read]}}}\n",
    )
    .unwrap();
    assert!(decoded.contains_key("reader"));
}

#[test]
fn development_role_remedy_names_the_file_that_declares_products() {
    for (inventory, file) in [
        ("", "dev.yaml"),
        ("products: {casework: {path: review}}\n", "service.yaml"),
    ] {
        let service = format!(
            "{HEADER}{inventory}roles: {{reader: {{actorKind: human, accessProfiles: {{breg: [read]}}}}}}\n"
        );
        let role = decode_role_document("service.yaml", service.as_bytes()).unwrap();
        let report = role
            .validate_development_references(&BTreeSet::from(["reader"]), |_, _| None)
            .unwrap_err();
        let [diagnostic] = report.diagnostics() else {
            panic!("expected one role reference diagnostic: {report}");
        };
        assert_eq!(diagnostic.code, "identity.deployment.unknown-product");
        assert_eq!(
            diagnostic.suggested_action,
            format!(
                "List this product in {file} if supported, or change the role in service.yaml."
            )
        );
    }
}

#[test]
fn validates_profiles_for_supplied_products_and_requires_facts_for_assigned_roles() {
    let document = decode_role_document(
        "service.yaml",
        format!(
            "{HEADER}roles:\n  reader:\n    actorKind: human\n    accessProfiles:\n      breg: [read]\n  publisher:\n    actorKind: human\n    accessProfiles:\n      notifications: [publish]\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let profiles = |product: &str, profile: &str| (product == "breg").then_some(profile == "read");
    assert!(document
        .validate_references(&BTreeSet::from(["reader"]), profiles)
        .is_ok());
    let report = document
        .validate_references(&BTreeSet::from(["publisher"]), profiles)
        .unwrap_err();
    let [diagnostic] = report.diagnostics() else {
        panic!("expected exactly one diagnostic: {report}");
    };
    assert_eq!(diagnostic.code, "identity.deployment.unknown-product");
    assert_eq!(
        diagnostic.path,
        "/roles/publisher/accessProfiles/notifications"
    );
    assert_eq!(diagnostic.source.as_ref().unwrap().line, Some(11));

    let report = document
        .validate_references(&BTreeSet::new(), |product, _| {
            (product == "breg").then_some(false)
        })
        .unwrap_err();
    let [diagnostic] = report.diagnostics() else {
        panic!("expected exactly one diagnostic: {report}");
    };
    assert_eq!(diagnostic.code, "identity.deployment.unknown-profile");
    assert_eq!(diagnostic.path, "/roles/reader/accessProfiles/breg");
}

#[test]
fn a_flow_role_requires_identity_facts_before_assignment() {
    let source = format!(
        "{HEADER}roles:\n  intake:\n    actorKind: service\n    accessProfiles: {{flow: [submit]}}\n"
    );
    let roles = decode_role_document("service.yaml", source.as_bytes()).unwrap();
    roles
        .validate_references(&BTreeSet::new(), |_, _| None)
        .unwrap();
    let assigned = BTreeSet::from(["intake"]);
    assert!(roles.validate_references(&assigned, |_, _| None).is_err());
    assert!(roles
        .validate_references(&assigned, |_, _| Some(false))
        .is_err());
    roles
        .validate_references(&assigned, |product, profile| {
            (product == "flow").then_some(profile == "submit")
        })
        .unwrap();
}

#[test]
fn an_unassigned_role_requires_a_known_product_or_supplied_facts() {
    let authored = |product| {
        format!(
            "{HEADER}roles:\n  unused:\n    actorKind: human\n    accessProfiles:\n      {product}: [read]\n"
        )
    };
    let assigned = BTreeSet::new();
    let known = authored("notifications");
    decode_role_document("service.yaml", known.as_bytes())
        .unwrap()
        .validate_references(&assigned, |_, _| None)
        .unwrap();

    let external = authored("external-registry");
    let document = decode_role_document("service.yaml", external.as_bytes()).unwrap();
    let refused = document
        .validate_references(&assigned, |_, _| None)
        .unwrap_err();
    let [diagnostic] = refused.diagnostics() else {
        panic!("expected one service reference diagnostic: {refused}");
    };
    assert_eq!(diagnostic.code, "identity.deployment.unknown-product");
    assert_eq!(
        diagnostic.path,
        "/roles/unused/accessProfiles/external-registry"
    );
    let source = diagnostic.source.as_ref().unwrap();
    assert_eq!(source.file, "service.yaml");
    assert_eq!((source.line, source.column), (Some(7), Some(7)));
    document
        .validate_references(&assigned, |product, profile| {
            (product == "external-registry").then_some(profile == "read")
        })
        .unwrap();
}

#[test]
fn a_page_can_use_a_human_role_without_product_permissions() {
    let page = "functions: {issue: {callers: {page: {roles: [officer]}}}}\n";
    let officer = "roles: {officer: {actorKind: human}}\n";
    assert!(roles(&format!("{page}{officer}")).unwrap()["officer"]
        .access_profiles
        .is_empty());
    assert!(roles(officer)
        .unwrap_err()
        .render_human()
        .contains("Nothing uses this role"));
    for role in ["actorKind: service", "actorKind: human, accessProfiles: {}"] {
        assert!(roles(&format!("{page}roles: {{officer: {{{role}}}}}\n")).is_err());
    }
}

#[test]
fn rejects_empty_duplicate_and_authority_bearing_role_members() {
    for body in [
        "roles: {}\n",
        "roles: {reader: {actorKind: human, accessProfiles: {breg: [read, read]}}}\n",
        "roles: {reader: {actorKind: human, scopes: [read], accessProfiles: {breg: [read]}}}\n",
        "roles: {reader: {actorKind: human, claims: [registry_purpose], accessProfiles: {breg: [read]}}}\n",
    ] {
        assert!(roles(body).is_err(), "{body}");
    }
}

#[test]
fn repeated_role_members_point_to_the_repeated_item() {
    for (body, repeated, pointer) in [
        (
            "roles: {reader: {actorKind: human, claims: [district, district], accessProfiles: {breg: [read]}}}\n",
            "district",
            "/roles/reader/claims/1",
        ),
        (
            "roles: {reader: {actorKind: human, accessProfiles: {breg: [read, read]}}}\n",
            "read",
            "/roles/reader/accessProfiles/breg/1",
        ),
    ] {
        let report = roles(body).unwrap_err();
        let [diagnostic] = report.diagnostics() else {
            panic!("expected exactly one diagnostic: {report}");
        };
        assert_eq!(diagnostic.code, "config.duplicate-item");
        assert_eq!(diagnostic.path, pointer);
        let source = diagnostic.source.as_ref().unwrap();
        assert_eq!(source.line, Some(3));
        assert_eq!(source.column, Some(body.rfind(repeated).unwrap() + 1));
    }
}

#[test]
fn derives_only_the_union_of_the_named_admitted_profiles() {
    let roles =
        roles("roles: {reader: {actorKind: human, accessProfiles: {breg: [a, b]}}}\n").unwrap();
    let mut facts = IdentityFacts::new(
        "breg",
        "https://issuer.example",
        "urn:breg",
        Admission::Unrestricted,
    );
    for (id, scope, purpose) in [
        ("a", "read", "work"),
        ("b", "list", "work"),
        ("c", "write", "other"),
    ] {
        facts.access_profiles.push(
            serde_json::from_value(serde_json::json!({
                "id": id, "scopes": [scope], "purposes": [purpose], "requesterClients": ["worker"]
            }))
            .unwrap(),
        );
    }
    let derive = |facts: &IdentityFacts, client| {
        derive_roles(
            &roles,
            &["reader".to_owned()],
            client,
            &BTreeMap::new(),
            |product| (product == facts.product).then_some(facts),
        )
    };
    let authority = derive(&facts, "worker").unwrap();
    assert_eq!(authority.products["breg"].scopes, ["list", "read"]);
    assert_eq!(authority.products["breg"].purposes, ["work"]);
    assert!(derive(&facts, "other-client").is_err());
    facts.access_profiles.retain(|profile| profile.id != "b");
    assert!(derive(&facts, "worker").is_err());
}

#[test]
fn holder_claims_cannot_select_an_unassigned_profile_or_supply_extra_scope() {
    let roles = roles(
        "roles: {reader: {actorKind: human, claims: [custom_scope], accessProfiles: {breg: [read]}}}\n",
    )
    .unwrap();
    let mut facts = IdentityFacts::new(
        "breg",
        "https://issuer.example",
        "urn:breg",
        Admission::Unrestricted,
    );
    facts
        .claims
        .insert("custom_scope".into(), ClaimType::StringArray);
    for id in ["read", "second"] {
        facts.access_profiles.push(
            serde_json::from_value(serde_json::json!({
                "id": id, "scopes": ["read"], "selectedBy": {"custom_scope": ["read"]}
            }))
            .unwrap(),
        );
    }
    let derive = |facts: &IdentityFacts, value| {
        derive_roles(
            &roles,
            &["reader".to_owned()],
            "worker",
            &BTreeMap::from([("custom_scope".to_owned(), value)]),
            |_| Some(facts),
        )
    };
    assert!(derive(&facts, serde_json::json!(["read"])).is_err());
    facts.access_profiles.pop();
    assert!(derive(&facts, serde_json::json!(["read"])).is_ok());
    assert!(derive(&facts, serde_json::json!(["read", "write"])).is_err());
    assert!(derive(&facts, serde_json::json!(["read", null])).is_err());
}

#[test]
fn profiles_and_claims_stay_with_their_own_products() {
    let roles = roles(
        "roles: {reader: {actorKind: human, claims: [district], accessProfiles: {breg: [read], casework: [read]}}}\n",
    )
    .unwrap();
    let mut breg = IdentityFacts::new(
        "breg",
        "https://issuer.example",
        "urn:breg",
        Admission::Unrestricted,
    );
    let mut casework = IdentityFacts::new(
        "casework",
        "https://issuer.example",
        "urn:casework",
        Admission::Unrestricted,
    );
    breg.claims.insert("district".to_owned(), ClaimType::String);
    breg.access_profiles.push(
        serde_json::from_value(serde_json::json!({
            "id": "read", "scopes": ["registry:read"], "requiredClaims": ["district"]
        }))
        .unwrap(),
    );
    casework.access_profiles.push(
        serde_json::from_value(serde_json::json!({
            "id": "read", "scopes": ["casework:review"]
        }))
        .unwrap(),
    );
    let claims = BTreeMap::from([("district".to_owned(), Value::String("fixture".to_owned()))]);
    let authority = derive_roles(&roles, &["reader".to_owned()], "worker", &claims, |id| {
        [&breg, &casework]
            .into_iter()
            .find(|facts| facts.product == id)
    })
    .unwrap();
    assert_eq!(authority.products["breg"].scopes, ["registry:read"]);
    assert_eq!(authority.products["breg"].claims, claims);
    assert_eq!(authority.products["casework"].scopes, ["casework:review"]);
    assert!(authority.products["casework"].claims.is_empty());
    assert!(
        derive_roles(&roles, &["reader".to_owned()], "worker", &claims, |_| Some(
            &breg
        ))
        .is_err()
    );
}

#[test]
fn every_reader_of_roles_refuses_the_product_name_for_several_projects() {
    let role = |product: &str, projects: &str, key: &str| {
        roles(&format!(
            "products: {{{product}: {projects}}}\nroles: {{clerk: {{actorKind: human, accessProfiles: {{{key}: [staff]}}}}}}\n"
        ))
    };
    let several = "{projects: {north: {path: north}, south: {path: south}}}";
    for product in ["breg", "casework", "evidence"] {
        let report = role(product, several, product).unwrap_err();
        assert_eq!(report.diagnostics()[0].code, "rstack.service.role-project");
        assert!(role(product, several, "north").is_ok());
        assert!(role(product, "{projects: {north: {path: north}}}", product).is_ok());
    }
    assert!(role("casework", "{path: north}", "casework").is_ok());
    // The key is then the ID of one project, and says which one it means.
    let named = "{projects: {breg: {path: north}, land: {path: south}}}";
    assert!(role("breg", named, "breg").is_ok());
}

#[test]
fn a_second_register_names_every_role_and_the_key_of_the_first_one() {
    let service = |projects: &str| {
        roles(&format!(
            "products: {{breg: {{projects: {projects}}}}}
roles:
  clerk: {{actorKind: human, accessProfiles: {{breg: [staff]}}}}
  public: {{actorKind: service, accessProfiles: {{breg: [open]}}}}
"
        ))
    };
    assert!(service("{births: {path: births}}").is_ok());
    let report = service("{births: {path: births}, land: {path: land}}").unwrap_err();
    assert_eq!(report.diagnostics().len(), 2, "{report}");
    for (diagnostic, (role, line)) in report
        .diagnostics()
        .iter()
        .zip([("clerk", 5), ("public", 6)])
    {
        assert_eq!(diagnostic.code, "rstack.service.role-project");
        assert_eq!(
            diagnostic.path,
            format!("/roles/{role}/accessProfiles/breg")
        );
        let source = diagnostic.source.as_ref().unwrap();
        assert_eq!(source.file, "service.yaml");
        assert_eq!(source.line, Some(line));
        assert_eq!(
            diagnostic.message,
            format!("Role {role} uses the key breg, and this service has several BReg projects: births, land. The key does not say which one the role means.")
        );
        assert_eq!(
            diagnostic.suggested_action,
            format!("In service.yaml, under accessProfiles of role {role}, replace breg with the ID of each project the role needs: births, land. This includes the project that breg meant when it was the only one.")
        );
    }
}

#[test]
fn every_check_of_roles_asks_for_the_product_name_of_the_only_project() {
    let document = |projects: &str| {
        decode_role_document(
            "service.yaml",
            format!("{HEADER}products: {{breg: {{projects: {projects}}}}}\nroles: {{clerk: {{actorKind: human, accessProfiles: {{births: [reader]}}}}}}\n").as_bytes(),
        )
        .unwrap()
    };
    let one = document("{births: {path: births}}");
    let unassigned = BTreeSet::new();
    for refused in [
        one.validate_references(&unassigned, |_, _| None),
        one.validate_development_references(&unassigned, |_, _| None),
        one.validate_instance_references(&unassigned, |_, _| None, |_| true),
    ] {
        let report = refused.unwrap_err();
        let [diagnostic] = report.diagnostics() else {
            panic!("expected one role reference diagnostic: {report}");
        };
        assert_eq!(diagnostic.code, "identity.deployment.unknown-product");
        assert_eq!(diagnostic.path, "/roles/clerk/accessProfiles/births");
        assert_eq!(
            diagnostic.message,
            "Role clerk uses the project ID births, and births is the only BReg project of this service."
        );
        assert!(
            diagnostic.suggested_action.starts_with(
                "In service.yaml, under accessProfiles of role clerk, replace births with breg."
            ),
            "{diagnostic:?}"
        );
    }
    // A deployment can give its instances names of its own.
    assert!(one
        .validate_references(&unassigned, |_, _| Some(true))
        .is_ok());
    let two = document("{births: {path: births}, land: {path: land}}");
    assert!(two
        .validate_references(&unassigned, |_, _| Some(true))
        .is_ok());
}

#[test]
fn an_unassigned_role_can_name_a_system_outside_the_service() {
    let found = |products: &str, key: &str, assigned: &[&str]| {
        let source = format!(
            "{HEADER}{products}roles: {{worker: {{actorKind: service, accessProfiles: {{{key}: [work]}}}}}}\n"
        );
        let document = decode_role_document("service.yaml", source.as_bytes()).unwrap();
        let assigned = assigned.iter().copied().collect();
        [
            document.validate_references(&assigned, |_, _| None),
            document.validate_development_references(&assigned, |_, _| None),
        ]
        .map(|checked| checked.is_err())
    };
    let register = "products: {breg: {projects: {births: {path: births}}}}\n";
    let with_flow = "products: {flow: {projects: {steps: {path: steps}}}}\n";
    for products in ["", register, with_flow] {
        assert_eq!(found(products, "partner", &[]), [false; 2], "{products}");
        // Someone who holds the role needs a token for that system.
        assert_eq!(found(products, "partner", &["worker"]), [true; 2]);
    }
    assert_eq!(found(with_flow, "laboratory", &[]), [false; 2]);
    assert_eq!(found(with_flow, "laboratory", &["worker"]), [true; 2]);
    for products in ["", register] {
        assert_eq!(found(products, "laboratory", &[]), [true; 2], "{products}");
    }
}

#[test]
fn a_connection_takes_the_profiles_of_its_own_project() {
    let service = |roles: &str| {
        let source = format!(
            "apiVersion: {API_VERSION}
kind: {KIND}
products: {{breg: {{projects: {{breg: {{path: people}}, land: {{path: land}}}}}}}}
roles:
{roles}"
        );
        decode_service_roles("service.yaml", source.as_bytes()).unwrap()
    };
    let profiles = |roles: &ServiceRoles, connections: &[(&str, &str)], alias: &str| {
        let assigned = assign_roles(roles, &["worker".to_owned()]).unwrap();
        connection_profiles(
            roles,
            &assigned,
            &connections.iter().copied().collect(),
            alias,
        )
        .map(|profiles| profiles.iter().copied().collect::<Vec<_>>().join(" "))
    };
    let registers = [("breg", "breg"), ("land", "breg")];

    let both = service("  worker: {actorKind: service, accessProfiles: {breg: [people-reader], land: [land-reader]}}\n");
    assert_eq!(
        profiles(&both, &registers, "breg").as_deref(),
        Some("people-reader")
    );
    assert_eq!(
        profiles(&both, &registers, "land").as_deref(),
        Some("land-reader")
    );

    let first =
        service("  worker: {actorKind: service, accessProfiles: {breg: [people-reader]}}\n");
    assert_eq!(
        profiles(&first, &registers, "breg").as_deref(),
        Some("people-reader")
    );
    assert_eq!(profiles(&first, &registers, "land"), None);

    // One other role shows that the service names this register by its ID.
    let elsewhere = service(
        "  worker: {actorKind: service, accessProfiles: {breg: [people-reader]}}
  clerk: {actorKind: human, accessProfiles: {land: [clerk]}}\n",
    );
    assert_eq!(profiles(&elsewhere, &[("land", "breg")], "land"), None);
}

#[test]
fn a_connection_may_have_any_alias_when_the_product_has_one_project() {
    let roles = decode_service_roles(
        "service.yaml",
        format!(
            "apiVersion: {API_VERSION}
kind: {KIND}
roles:
  worker:
    actorKind: service
    accessProfiles: {{breg: [reader], documents: [custodian], notifications: [sender], partner: [notify]}}
  second:
    actorKind: service
    accessProfiles: {{outbox: [sender], receiver: [notify]}}
"
        )
        .as_bytes(),
    )
    .unwrap();
    let connections = BTreeMap::from([
        ("register", "breg"),
        ("documents", "document-generation"),
        ("outbox", "notifications"),
        ("receiver", "partner"),
    ]);
    let held = |role: &str, alias: &str| {
        let assigned = assign_roles(&roles, &[role.to_owned()]).unwrap();
        connection_profiles(&roles, &assigned, &connections, alias)
            .map(|profiles| profiles.iter().copied().collect::<Vec<_>>().join(" "))
    };
    assert_eq!(held("worker", "register").as_deref(), Some("reader"));
    // The alias is the name of another product.
    assert_eq!(held("worker", "documents"), None);
    for role in ["worker", "second"] {
        assert_eq!(held(role, "outbox").as_deref(), Some("sender"));
        assert_eq!(held(role, "receiver").as_deref(), Some("notify"));
    }
}
