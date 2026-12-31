use super::*;

pub(crate) const DEPLOYMENT: &str =
    "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit:
  handle: registry
  name: Registry
clients:
  - id: case-portal
    publicJwksFile: keys/case-portal.jwks.json
    roles: [case-read]
    claims:
      registry_actor_kind: service
  - id: field-agent
    publicJwksFile: keys/field-agent.jwks.json
    roles: [invoke]
browserApps:
  - id: staff-portal
    clientSecretRef: secret:env/STAFF_PORTAL_CLIENT_SECRET
    origin: https://staff.registry.example
    redirectUris: [https://staff.registry.example/auth/callback]
    product: breg
    tokenAttributes: [registry_actor_kind]
    roles: [case-read]
users:
  - id: officer-one
    username: officer-one
    email: officer.one@agency.example
    passwordRef: secret:env/OFFICER_ONE_PASSWORD
    claims:
      registry_actor_kind: human
    roles: [case-read]
";

fn read_text(text: &str) -> Result<(IdentityDeployment, Document), ToolingError> {
    read("deployment.yaml", text.as_bytes())
}

fn codes(text: &str) -> Vec<String> {
    match read_text(text) {
        Ok(_) => Vec::new(),
        Err(error) => error
            .report()
            .expect("a refused file")
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.clone())
            .collect(),
    }
}

#[test]
fn a_complete_deployment_reads() {
    let (deployment, _) = read_text(DEPLOYMENT).expect("reads");
    assert_eq!(deployment.organization_unit.handle, "registry");
    assert_eq!(deployment.clients.len(), 2);
    assert_eq!(
        deployment.clients[0].public_jwks_file,
        "keys/case-portal.jwks.json"
    );
    assert_eq!(deployment.browser_apps[0].product, "breg");
    assert_eq!(deployment.users[0].roles, ["case-read"]);
    let missing = DEPLOYMENT.trim_end().strip_suffix("roles: [case-read]").unwrap();
    let error = read_text(missing).expect_err("the account must say whether it has roles");
    assert!(error.report().unwrap().diagnostics()[0].suggested_action.contains("roles: []"));
    assert_eq!(
        deployment.jwks_files(),
        ["keys/case-portal.jwks.json", "keys/field-agent.jwks.json"]
    );
    assert_eq!(
        deployment.required_environment(),
        [
            "OFFICER_ONE_PASSWORD".to_owned(),
            "STAFF_PORTAL_CLIENT_SECRET".to_owned()
        ]
    );
}

#[test]
fn secrets_are_environment_references_only() {
    for bad in [
        DEPLOYMENT.replace("secret:env/STAFF_PORTAL_CLIENT_SECRET", "secret:file/app"),
        DEPLOYMENT.replace("clientSecretRef: secret:env/STAFF_PORTAL_CLIENT_SECRET", "clientSecret: plain-text-value"),
        DEPLOYMENT.replace("secret:env/OFFICER_ONE_PASSWORD", "hunter2hunter2"),
    ] {
        assert!(read_text(&bad).is_err(), "accepted:\n{bad}");
    }
    assert!(codes(&DEPLOYMENT.replace("secret:env/STAFF_PORTAL_CLIENT_SECRET", "secret:file/app"))
        .contains(&"identity.deployment.environment-secret-only".to_owned()));
}

#[test]
fn one_secret_name_cannot_serve_two_secrets() {
    let bad = DEPLOYMENT.replace("OFFICER_ONE_PASSWORD", "STAFF_PORTAL_CLIENT_SECRET");
    assert!(codes(&bad).contains(&"identity.deployment.duplicate-secret".to_owned()));
}

#[test]
fn key_files_are_relative_paths_inside_the_deployment_directory() {
    for path in ["/etc/keys/a.json", "../keys/a.json", "keys/../../a.json", "keys\\a.json", ""] {
        let bad = DEPLOYMENT.replace("keys/case-portal.jwks.json", path);
        assert!(
            codes(&bad).contains(&"identity.deployment.invalid-path".to_owned())
                || read_text(&bad).is_err(),
            "accepted {path}"
        );
    }
}

#[test]
fn identities_are_unique_and_machine_clients_require_roles() {
    let duplicate = DEPLOYMENT.replace("id: field-agent", "id: case-portal");
    assert!(codes(&duplicate).contains(&"identity.deployment.duplicate-client".to_owned()));
    let ungranted = DEPLOYMENT.replace("    roles: [invoke]\n", "    roles: []\n");
    assert!(codes(&ungranted).contains(&"identity.deployment.no-roles".to_owned()));
    let reused = DEPLOYMENT.replace("id: staff-portal", "id: case-portal");
    assert!(codes(&reused).contains(&"identity.deployment.duplicate-client".to_owned()));
}

#[test]
fn browser_apps_need_https_and_users_need_a_real_email() {
    let http = DEPLOYMENT.replace("origin: https://staff.registry.example", "origin: http://staff.registry.example");
    assert!(codes(&http).contains(&"identity.deployment.invalid-origin".to_owned()));
    let email = DEPLOYMENT.replace("officer.one@agency.example", "not-an-email");
    assert!(codes(&email).contains(&"identity.deployment.invalid-email".to_owned()));
}

#[test]
fn unknown_keys_and_wrong_kinds_are_refused() {
    assert!(read_text(&format!("{DEPLOYMENT}issuer: https://id.example\n")).is_err());
    assert!(read_text(&DEPLOYMENT.replace("PlatformIdentityDeployment", "PlatformIdentityFacts")).is_err());
}

#[test]
fn template_syntax_is_refused_in_every_copied_string() {
    for bad in [
        DEPLOYMENT.replace("name: Registry", "name: \"{{.DATABASE_PASSWORD}}\""),
        DEPLOYMENT.replace(
            "registry_actor_kind: service",
            "registry_actor_kind: \"{{.SIGNING_KEY}}\"",
        ),
        DEPLOYMENT.replace("officer.one@agency.example", "officer{{.X}}@agency.example"),
        DEPLOYMENT.replace("https://staff.registry.example/auth/callback", "https://staff.registry.example/{{cb"),
        DEPLOYMENT.replace("name: Registry", "name: \"\\x7b\\x7bX\""),
    ] {
        assert!(
            read("deployment.yaml", bad.as_bytes()).is_err(),
            "accepted:\n{bad}"
        );
    }
}

#[test]
fn an_explicit_actor_kind_is_one_the_runtime_parses() {
    for bad in [
        DEPLOYMENT.replace("registry_actor_kind: service", "registry_actor_kind: robot"),
        DEPLOYMENT.replace("registry_actor_kind: service", "registry_actor_kind: Service"),
        DEPLOYMENT.replace("registry_actor_kind: human", "registry_actor_kind: robot"),
    ] {
        assert!(
            codes(&bad).contains(&"identity.deployment.unknown-actor-kind".to_owned()),
            "accepted:\n{bad}"
        );
    }
    for kind in ["human", "agent", "service"] {
        let good = DEPLOYMENT.replace(
            "registry_actor_kind: service",
            &format!("registry_actor_kind: {kind}"),
        );
        assert!(read_text(&good).is_ok(), "refused {kind}");
    }
    // A list is the wrong type for the single-valued kind, not an unknown kind.
    assert_eq!(
        placed_codes(&DEPLOYMENT.replace(
            "registry_actor_kind: service",
            "registry_actor_kind: [service]"
        )),
        [at(
            "identity.deployment.claim-type",
            "/clients/0/claims/registry_actor_kind"
        )]
    );
}

/// Every list the format states as a set refuses a repeat at the repeat,
/// naming the first, as every set does (CFG-ID-6).
#[test]
fn every_set_list_refuses_a_repeat_at_the_repeat() {
    let sets = DEPLOYMENT
        .replace(
            "    tokenAttributes: [registry_actor_kind]\n",
            "    tokenAttributes: [registry_actor_kind]\n    userTypes: [farmer]\n",
        )
        .replace(
            "users:\n",
            "userTypes:\n  - id: farmer\n    name: Farmer\n    attributes: [national_id]\nusers:\n",
        )
        .replace(
            "      registry_actor_kind: human\n",
            "      registry_actor_kind: human\n      review_districts: [north]\n",
        );
    read_text(&sets).expect("reads");
    for (from, to, at) in [
        (
            "    roles: [invoke]\n",
            "    roles: [invoke, invoke]\n",
            "/clients/1/roles/1",
        ),
        (
            "redirectUris: [https://staff.registry.example/auth/callback]",
            "redirectUris: [https://staff.registry.example/auth/callback, https://staff.registry.example/auth/callback]",
            "/browserApps/0/redirectUris/1",
        ),
        (
            "tokenAttributes: [registry_actor_kind]",
            "tokenAttributes: [registry_actor_kind, registry_actor_kind]",
            "/browserApps/0/tokenAttributes/1",
        ),
        ("userTypes: [farmer]", "userTypes: [farmer, farmer]", "/browserApps/0/userTypes/1"),
        (
            "attributes: [national_id]",
            "attributes: [national_id, national_id]",
            "/userTypes/0/attributes/1",
        ),
        (
            "review_districts: [north]",
            "review_districts: [north, north]",
            "/users/0/claims/review_districts/1",
        ),
    ] {
        assert!(sets.contains(from), "{from}");
        let Err(error) = read_text(&sets.replace(from, to)) else {
            panic!("{at}: accepted");
        };
        let found: Vec<(String, Vec<String>)> = error
            .report()
            .expect("a refused file")
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.duplicate-item")
            .map(|diagnostic| {
                (
                    diagnostic.path.clone(),
                    diagnostic.related.iter().map(|related| related.path.clone()).collect(),
                )
            })
            .collect();
        let first = format!("{}/0", at.rsplit_once('/').expect("an index").0);
        assert_eq!(found, [(at.to_owned(), vec![first])], "{at}");
    }
}

/// `DEPLOYMENT` with child units `north` and `south`, the officer placed in
/// `north` and the case portal in `south`.
fn with_units() -> String {
    DEPLOYMENT
        .replace(
            "  name: Registry\n",
            "  name: Registry\n  units:\n    - handle: north\n      name: North district\n    - handle: south\n",
        )
        .replace(
            "      registry_actor_kind: service\n",
            "      registry_actor_kind: service\n      ouHandle: south\n",
        )
        .replace(
            "      registry_actor_kind: human\n",
            "      registry_actor_kind: human\n      ouHandle: north\n",
        )
}

fn units_of(text: &str) -> Vec<String> {
    let units = codes(text);
    units
        .into_iter()
        .filter(|code| code == "identity.deployment.invalid-unit")
        .collect()
}

#[test]
fn units_read_with_a_name_or_without_one() {
    let (deployment, _) = read_text(&with_units()).expect("reads");
    let units = &deployment.organization_unit.units;
    assert_eq!(units.len(), 2);
    assert_eq!(units[0].handle, "north");
    assert_eq!(units[0].name.as_deref(), Some("North district"));
    assert_eq!(units[1].handle, "south");
    assert_eq!(units[1].name, None);
    assert_eq!(units[1].name_or_handle(), "south");
    assert_eq!(
        deployment.users[0].claims["ouHandle"],
        ClaimValue::One("north".into())
    );
}

#[test]
fn units_must_be_valid_distinct_and_differ_from_the_deployment_unit() {
    for handle in [
        "",
        "has space",
        "slash/inside",
        "caf\u{e9}",
        "default",
        "registry",
        &"a".repeat(65),
    ] {
        let bad = with_units().replace("handle: south", &format!("handle: \"{handle}\""));
        // The placed client names `south`, which no longer exists.
        let found = units_of(&bad);
        assert_eq!(found, ["identity.deployment.invalid-unit"], "accepted {handle:?}");
    }
    for handle in ["South", "zone-a", "zone_b", "d.1", &"a".repeat(64)] {
        let good = with_units()
            .replace("handle: south", &format!("handle: {handle}"))
            .replace("ouHandle: south", &format!("ouHandle: {handle}"));
        assert!(read_text(&good).is_ok(), "refused {handle:?}");
    }
    let named_twice = with_units().replace(
        "    - handle: south\n",
        "    - handle: south\n      name: North district\n",
    );
    assert_eq!(units_of(&named_twice), ["identity.deployment.invalid-unit"]);
    let empty_name = with_units().replace("name: North district", "name: \"\"");
    assert_eq!(units_of(&empty_name), ["identity.deployment.invalid-unit"]);
    let long_name = with_units().replace("North district", &"n".repeat(101));
    assert_eq!(units_of(&long_name), ["identity.deployment.invalid-unit"]);
    let mut many = String::from("  name: Registry\n  units:\n");
    for index in 0..257 {
        many.push_str(&format!("    - handle: unit-{index}\n"));
    }
    let too_many = DEPLOYMENT.replace("  name: Registry\n", &many);
    assert_eq!(units_of(&too_many), ["identity.deployment.invalid-unit"]);
    let mut at_most = String::from("  name: Registry\n  units:\n");
    for index in 0..256 {
        at_most.push_str(&format!("    - handle: unit-{index}\n"));
    }
    assert!(read_text(&DEPLOYMENT.replace("  name: Registry\n", &at_most)).is_ok());
}

#[test]
fn leaf_unit_handles_must_be_unique_across_the_deployment() {
    let repeated = with_units().replace("handle: south", "handle: north");
    let (code, pointer) = {
        let Err(error) = read_text(&repeated) else {
            panic!("accepted a repeated leaf handle")
        };
        let found: Vec<_> = error
            .report()
            .expect("a refused file")
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "identity.deployment.invalid-unit")
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].clone()
    };
    assert_eq!(code, "identity.deployment.invalid-unit");
    assert_eq!(pointer, "/organizationUnit/units/1");
    // Handles that differ only by case are different values and both read.
    let cased = with_units()
        .replace("handle: south", "handle: North")
        .replace("ouHandle: south", "ouHandle: North");
    assert!(read_text(&cased).is_ok());
}

#[test]
fn a_unit_claim_naming_no_unit_is_refused() {
    let user = with_units().replace("ouHandle: north", "ouHandle: east");
    let client = with_units().replace("ouHandle: south", "ouHandle: east");
    for (bad, pointer) in [
        (user, "/users/0/claims/ouHandle"),
        (client, "/clients/0/claims/ouHandle"),
    ] {
        let Err(error) = read_text(&bad) else {
            panic!("accepted a unit claim naming no unit")
        };
        let found: Vec<_> = error
            .report()
            .expect("a refused file")
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect();
        assert_eq!(
            found,
            [("identity.deployment.unknown-unit".to_owned(), pointer.to_owned())]
        );
    }
    // A deployment that states no units has no unit a claim could name.
    let none = DEPLOYMENT.replace(
        "      registry_actor_kind: human\n",
        "      registry_actor_kind: human\n      ouHandle: north\n",
    );
    assert!(codes(&none).contains(&"identity.deployment.unknown-unit".to_owned()));
    // A client claim holding a list is the wrong type for the single unit.
    let list = with_units().replace("ouHandle: south", "ouHandle: [south]");
    assert_eq!(
        placed_codes(&list),
        [at(
            "identity.deployment.claim-type",
            "/clients/0/claims/ouHandle"
        )]
    );
}

#[test]
fn user_types_cannot_declare_the_unit_claim() {
    let with_type = |attributes: &str| {
        with_units().replace(
            "users:\n",
            &format!(
                "userTypes:\n  - id: farmer\n    name: Farmer\n    attributes: {attributes}\nusers:\n"
            ),
        )
    };
    read_text(&with_type("[national_id]")).expect("a type without the unit claim reads");
    let bad = with_type("[national_id, ouHandle]");
    assert_eq!(codes(&bad), ["identity.deployment.invalid-user-type"]);
}

const SESSION_APP: &str = "sessionApps:
  - id: citizen-pages
    clientSecretRef: secret:env/CITIZEN_PAGES_CLIENT_SECRET
    origin: https://pages.registry.example
    redirectUris: [https://pages.registry.example/auth/callback]
    postLogoutRedirectUris: [https://pages.registry.example/signed-out]
    products: [breg, evidence]
    tokenAttributes: [registry_actor_kind]
    roles: [case-read]
";

fn with_session_app() -> String {
    DEPLOYMENT.replace("users:\n", &format!("{SESSION_APP}users:\n"))
}

#[test]
fn a_session_application_and_a_person_audience_read() {
    let text = format!("personAudience: urn:registry:person\n{}", with_session_app());
    let (deployment, _) = read_text(&text).expect("reads");
    assert_eq!(deployment.person_audience.as_deref(), Some("urn:registry:person"));
    let app = &deployment.session_apps[0];
    assert_eq!(app.products, ["breg", "evidence"]);
    assert_eq!(
        app.post_logout_redirect_uris,
        ["https://pages.registry.example/signed-out"]
    );
    assert!(deployment
        .required_environment()
        .contains(&"CITIZEN_PAGES_CLIENT_SECRET".to_owned()));
}

#[test]
fn a_session_application_shares_the_client_id_and_secret_namespaces() {
    let reused = with_session_app().replace("id: citizen-pages", "id: staff-portal");
    assert!(codes(&reused).contains(&"identity.deployment.duplicate-client".to_owned()));
    let secret = with_session_app().replace("CITIZEN_PAGES_CLIENT_SECRET", "STAFF_PORTAL_CLIENT_SECRET");
    assert!(codes(&secret).contains(&"identity.deployment.duplicate-secret".to_owned()));
}

fn assert_invalid_products(text: &str, path: &str) {
    let Err(error) = read_text(text) else {
        panic!("accepted invalid products at {path}");
    };
    let diagnostics = error.report().expect("a refused file").diagnostics();
    assert_eq!(diagnostics.len(), 1);
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic.code, "identity.deployment.invalid-products");
    assert_eq!(diagnostic.path, path);
    assert_eq!(
        diagnostic.suggested_action,
        "List 1 to 8 distinct references. For Flow pages alone, use products: [flow]. Use the `product` name for a single instance and the name under `audiences` for each instance of a repeated product."
    );
}

#[test]
fn a_session_application_needs_https_addresses_and_one_to_eight_distinct_products() {
    let sign_out = with_session_app().replace("https://pages.registry.example/signed-out", "http://pages.registry.example/signed-out");
    assert!(codes(&sign_out).contains(&"identity.deployment.invalid-origin".to_owned()));
    let none = with_session_app().replace("products: [breg, evidence]", "products: []");
    assert_invalid_products(&none, "/sessionApps/0/products");
    let nine = with_session_app().replace(
        "products: [breg, evidence]",
        "products: [a, b, c, d, e, f, g, h, i]",
    );
    assert!(codes(&nine).contains(&"identity.deployment.invalid-products".to_owned()));
    let repeated = with_session_app().replace("products: [breg, evidence]", "products: [breg, breg]");
    assert!(read_text(&repeated).is_err());
}

#[test]
fn a_session_application_lets_users_sign_in() {
    let start = DEPLOYMENT.find("browserApps:").expect("the fixture states browserApps");
    let end = DEPLOYMENT.find("users:\n").expect("the fixture states users");
    let without_browser = format!("{}{}", &DEPLOYMENT[..start], &DEPLOYMENT[end..]);
    assert!(!without_browser.contains("browserApps"));
    assert!(codes(&without_browser).contains(&"identity.deployment.users-need-an-app".to_owned()));
    let with_session = without_browser.replace("users:\n", &format!("{SESSION_APP}users:\n"));
    assert_eq!(codes(&with_session), Vec::<String>::new());
}

#[test]
fn the_person_audience_must_be_an_absolute_uri() {
    let bad = format!("personAudience: not a uri\n{DEPLOYMENT}");
    assert!(codes(&bad).contains(&"identity.person-audience.invalid".to_owned()));
}

#[test]
fn audiences_read_and_a_bad_name_value_or_repeated_audience_is_refused() {
    let text =
        |entry: &str| format!("audiences:\n  farmers: urn:breg:farmers\n  {entry}\n{DEPLOYMENT}");
    for (entry, path, column) in [
        ("bad/name: urn:breg:land", "/audiences/bad~1name", 3),
        ("land: relative", "/audiences/land", 9),
        ("land: urn:breg:farmers", "/audiences/land", 9),
    ] {
        let Err(error) = read_text(&text(entry)) else {
            panic!("accepted invalid audiences at {path}");
        };
        let diagnostics = error.report().expect("a refused file").diagnostics();
        assert_eq!(diagnostics.len(), 1);
        let diagnostic = &diagnostics[0];
        assert_eq!(diagnostic.code, "identity.deployment.invalid-audiences");
        assert_eq!(diagnostic.path, path);
        assert_eq!(
            diagnostic.message,
            "an audiences entry is not a local identifier naming an absolute URI, or two names give one audience"
        );
        assert_eq!(
            diagnostic.suggested_action,
            "Write each entry as name: audience, with the audience the product's identity facts state, and each audience once."
        );
        let source = diagnostic.source.as_ref().expect("positioned diagnostic");
        assert_eq!((source.line, source.column), (Some(3), Some(column)));
        if entry == "land: urn:breg:farmers" {
            assert_eq!(diagnostic.related[0].path, "/audiences/farmers");
        }
    }
    let (deployment, _) = read_text(&text("land: urn:breg:land")).expect("distinct audiences read");
    assert_eq!(deployment.audiences["farmers"], "urn:breg:farmers");
    assert_eq!(deployment.audiences["land"], "urn:breg:land");
}

#[test]
fn a_client_declares_its_side_of_the_trust_line() {
    let (deployment, _) = read_text(DEPLOYMENT).expect("reads");
    assert_eq!(deployment.clients[0].side, None);
    let marked = DEPLOYMENT.replacen(
        "    publicJwksFile: keys/case-portal.jwks.json\n",
        "    publicJwksFile: keys/case-portal.jwks.json\n    side: registry\n",
        1,
    );
    let (deployment, _) = read_text(&marked).expect("reads");
    assert_eq!(deployment.clients[0].side, Some(Side::Registry));
    let unknown = marked.replace("side: registry", "side: elsewhere");
    assert!(read_text(&unknown).is_err());
}

/// The deployment file has no member that turns registration on: a user
/// type, a browser application and a session application each refuse one.
#[test]
fn the_deployment_file_cannot_turn_registration_on() {
    let base = format!(
        "{}userTypes:\n  - id: farmer\n    name: Farmer\n    attributes: [national_id]\n",
        with_session_app()
    );
    assert_eq!(codes(&base), Vec::<String>::new());
    let unknown = vec!["config.unknown-key".to_owned()];
    for member in ["allowSelfRegistration", "isRegistrationFlowEnabled"] {
        let user_type = base.replace(
            "    name: Farmer\n",
            &format!("    name: Farmer\n    {member}: true\n"),
        );
        assert_eq!(codes(&user_type), unknown, "user type {member}");
        let browser = base.replace(
            "    product: breg\n",
            &format!("    product: breg\n    {member}: true\n"),
        );
        assert_eq!(codes(&browser), unknown, "browser application {member}");
        let session = base.replace(
            "    products: [breg, evidence]\n",
            &format!("    products: [breg, evidence]\n    {member}: true\n"),
        );
        assert_eq!(codes(&session), unknown, "session application {member}");
    }
}

#[test]
fn retired_caller_binding_is_refused_even_for_a_client_with_roles() {
    let source = DEPLOYMENT.replace("    roles: [invoke]", "    roles: [invoke]\n    coordinatorProject: permits");
    let error = read_text(&source).unwrap_err();
    let report = error.report().unwrap();
    let [refusal] = report.diagnostics() else {
        panic!("expected one retired key");
    };
    assert_eq!(refusal.code, "config.removed-key");
    assert_eq!(refusal.path, "/clients/1/coordinatorProject");
    assert!(refusal.suggested_action.contains("Remove"));
}

#[test]
fn legacy_principal_grants_name_the_role_replacement() {
    for (group, fields) in [
        (
            "clients",
            "    publicJwksFile: keys/case-portal.jwks.json\n",
        ),
        ("browserApps", "    product: breg\n"),
        ("sessionApps", "    products: [breg]\n"),
        ("users", "    username: officer-one\n"),
    ] {
        let source = format!("apiVersion: {API_VERSION}\nkind: {KIND}\norganizationUnit: {{handle: registry, name: Registry}}\n{group}:\n  - id: principal\n{fields}    grants: []\n");
        let error = read("identity-deployment.yaml", source.as_bytes()).unwrap_err();
        let report = error.report().unwrap();
        let refused = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.removed-key")
            .expect("a retired key is diagnosed at the key");
        assert_eq!(refused.path, format!("/{group}/0/grants"));
        assert!(refused.suggested_action.contains("roles"));
        assert!(refused.suggested_action.contains("service.yaml"));
    }
}

#[test]
fn session_exchange_clients_require_all_four_members_and_allow_empty_roles() {
    let base = format!(
        "{DEPLOYMENT}sessionExchangeClients:\n  - id: citizen-product-exchange\n    identityProvider: https://esignet.example.org\n    products: [breg, casework]\n    roles: []\n"
    );
    let (deployment, _) = read_text(&base).expect("scope-free exchange client reads");
    assert_eq!(deployment.session_exchange_clients.len(), 1);
    assert_eq!(
        deployment.session_exchange_clients[0].id,
        "citizen-product-exchange"
    );
    assert_eq!(
        deployment.session_exchange_clients[0].identity_provider,
        "https://esignet.example.org"
    );
    assert_eq!(
        deployment.session_exchange_clients[0].products,
        ["breg", "casework"]
    );
    assert!(deployment.session_exchange_clients[0].roles.is_empty());

    let with_role = base.replace("roles: []", "roles: [resident-applicant]");
    let (deployment, _) = read_text(&with_role).expect("scoped exchange client reads");
    assert_eq!(
        deployment.session_exchange_clients[0].roles,
        ["resident-applicant"]
    );

    // Every one of the four members is required (CFG-EMPTY-3).
    for (from, to) in [
        (
            "  - id: citizen-product-exchange\n    identityProvider:",
            "  - identityProvider:",
        ),
        ("    identityProvider: https://esignet.example.org\n", ""),
        ("    products: [breg, casework]\n", ""),
        ("    roles: []\n", ""),
    ] {
        let missing = base.replace(from, to);
        assert_ne!(missing, base, "replacement matched nothing for {from}");
        assert!(read_text(&missing).is_err(), "accepted missing {from}");
    }

    // Duplicate client id across clients and sessionExchangeClients is refused.
    assert!(codes(&base.replace("citizen-product-exchange", "case-portal"))
        .contains(&"identity.deployment.duplicate-client".to_owned()));
    // Non-HTTPS or query/fragment identityProvider is refused.
    for bad_provider in [
        "http://esignet.example.org",
        "https://esignet.example.org?query=1",
        "https://esignet.example.org#frag",
        "https://user:pass@esignet.example.org",
        "esignet.example.org",
    ] {
        assert!(
            codes(&base.replace("https://esignet.example.org", bad_provider))
                .contains(&"identity.deployment.invalid-identity-provider".to_owned()),
            "accepted provider {bad_provider}"
        );
    }
    // Empty products, > 8 products, and duplicate products are refused.
    assert_invalid_products(
        &base.replace("products: [breg, casework]", "products: []"),
        "/sessionExchangeClients/0/products",
    );
    assert!(codes(&base.replace("products: [breg, casework]", "products: [breg, breg]"))
        .contains(&"config.duplicate-item".to_owned()));
    // Duplicate roles and > 16 roles are refused.
    assert!(codes(&base.replace("roles: []", "roles: [r1, r1]"))
        .contains(&"config.duplicate-item".to_owned()));
    let too_many_roles: Vec<String> = (0..=MAXIMUM_ROLES).map(|i| format!("r{i}")).collect();
    assert!(
        codes(&base.replace("roles: []", &format!("roles: [{}]", too_many_roles.join(", "))))
            .contains(&"identity.deployment.no-roles".to_owned())
    );
    // Standalone deployment with only sessionExchangeClients is valid.
    let only_exchange = format!(
        "apiVersion: {API_VERSION}\nkind: {KIND}\norganizationUnit: {{handle: registry, name: Registry}}\nsessionExchangeClients:\n  - id: citizen-product-exchange\n    identityProvider: https://esignet.example.org\n    products: [breg]\n    roles: []\n"
    );
    assert!(read_text(&only_exchange).is_ok());
}

fn placed_codes(text: &str) -> Vec<(String, String)> {
    match read_text(text) {
        Ok(_) => Vec::new(),
        Err(error) => error
            .report()
            .expect("a refused file")
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect(),
    }
}

fn at(code: &str, path: &str) -> (String, String) {
    (code.to_owned(), path.to_owned())
}

/// Every offending claim of a user or machine client is reported at its own
/// path, beside valid scalar and list claims, and no message repeats a value.
#[test]
fn each_offending_claim_is_refused_at_its_own_path() {
    let long = "x".repeat(513);
    let many = (0..33)
        .map(|n| format!("d{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let claims = format!(
        "      registry_role: officer\n      review_districts: [north, south]\n      review_wards: [one, \"\", three]\n      review_note: {long}\n      review_empty: []\n      review_many: [{many}]\n      review_long_member: [one, {long}]\n      \"bad/na~me\": x\n      registry_grant_scope: x\n      ouHandle: [north]\n"
    );
    let user = with_units().replace(
        "      registry_actor_kind: human\n      ouHandle: north\n",
        &format!("      registry_actor_kind: [human]\n{claims}"),
    );
    let client = with_units().replace(
        "      registry_actor_kind: service\n      ouHandle: south\n",
        &format!("      registry_actor_kind: [service]\n{claims}"),
    );
    let invalid = "identity.deployment.invalid-claim";
    let claim_type = "identity.deployment.claim-type";
    for (text, principal) in [(&user, "/users/0"), (&client, "/clients/0")] {
        let mut found = placed_codes(text);
        found.sort();
        let mut expected = vec![
            at(claim_type, &format!("{principal}/claims/ouHandle")),
            at(claim_type, &format!("{principal}/claims/registry_actor_kind")),
            at(invalid, &format!("{principal}/claims/bad~1na~0me")),
            at(invalid, &format!("{principal}/claims/registry_grant_scope")),
            at(invalid, &format!("{principal}/claims/review_empty")),
            at(invalid, &format!("{principal}/claims/review_long_member/1")),
            at(invalid, &format!("{principal}/claims/review_many")),
            at(invalid, &format!("{principal}/claims/review_note")),
            at(invalid, &format!("{principal}/claims/review_wards/1")),
        ];
        expected.sort();
        assert_eq!(found, expected, "{principal}");
        let Err(error) = read_text(text) else {
            panic!("accepted")
        };
        for diagnostic in error.report().unwrap().diagnostics() {
            for value in ["north", "officer", "xxxxxxxx", "d32", "na~me"] {
                assert!(
                    !diagnostic.message.contains(value),
                    "{}: {}",
                    diagnostic.path,
                    diagnostic.message
                );
            }
        }
    }
    // The valid claims alone read.
    let valid = with_units().replace(
        "      registry_actor_kind: human\n",
        "      registry_actor_kind: human\n      registry_role: officer\n      review_districts: [north, south]\n",
    );
    assert_eq!(placed_codes(&valid), []);
}

/// More than 16 claims is a property of the whole map, refused at it.
#[test]
fn more_than_sixteen_claims_are_refused_at_the_map() {
    let claims: String = (0..16)
        .map(|n| format!("      extra_{n}: x\n"))
        .collect();
    for (from, principal) in [
        ("      registry_actor_kind: human\n", "/users/0"),
        ("      registry_actor_kind: service\n", "/clients/0"),
    ] {
        let text = DEPLOYMENT.replace(from, &format!("{from}{claims}"));
        assert_eq!(
            placed_codes(&text),
            [at(
                "identity.deployment.invalid-claim",
                &format!("{principal}/claims")
            )],
            "{principal}"
        );
    }
}

/// A list claim is a set (CFG-ID-6): a repeat is refused with
/// `config.duplicate-item` at the later copy, naming the first, for a user
/// and a machine client, and never as a list too long.
#[test]
fn a_repeated_claim_value_is_refused_at_the_repeat() {
    let duplicates = |text: &str| -> Vec<(String, Vec<String>)> {
        let Err(error) = read_text(text) else {
            return Vec::new();
        };
        error
            .report()
            .expect("a refused file")
            .diagnostics()
            .iter()
            .map(|diagnostic| {
                assert_eq!(diagnostic.code, "config.duplicate-item", "{}", diagnostic.path);
                (
                    diagnostic.path.clone(),
                    diagnostic.related.iter().map(|related| related.path.clone()).collect(),
                )
            })
            .collect()
    };
    for (from, principal) in [
        ("      registry_actor_kind: human\n", "/users/0"),
        ("      registry_actor_kind: service\n", "/clients/0"),
    ] {
        let with = |list: &str| DEPLOYMENT.replace(from, &format!("{from}      review_districts: {list}\n"));
        let claim = format!("{principal}/claims/review_districts");
        assert_eq!(placed_codes(&with("[north, south]")), [], "{principal}");
        assert_eq!(
            duplicates(&with("[north, south, north]")),
            [(format!("{claim}/2"), vec![format!("{claim}/0")])],
            "{principal}"
        );
        let distinct: Vec<String> = (0..32).map(|n| format!("d{n}")).collect();
        assert_eq!(
            placed_codes(&with(&format!("[{}]", distinct.join(", ")))),
            [],
            "{principal}"
        );
        let mut repeated = distinct.clone();
        repeated[31] = "d7".to_owned();
        assert_eq!(
            duplicates(&with(&format!("[{}]", repeated.join(", ")))),
            [(format!("{claim}/31"), vec![format!("{claim}/7")])],
            "{principal}"
        );
        let Err(error) = read_text(&with("[north, north]")) else {
            panic!("accepted a repeat")
        };
        let [diagnostic] = error.report().unwrap().diagnostics() else {
            panic!("expected one diagnostic")
        };
        assert!(!diagnostic.message.contains("north"), "{}", diagnostic.message);
    }
}
