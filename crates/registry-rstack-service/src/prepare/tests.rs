// SPDX-License-Identifier: Apache-2.0
use super::*;

const REGISTER: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ACTION: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const CONTRACT: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const PACKAGE: &str = "sha256:4444444444444444444444444444444444444444444444444444444444444444";

fn roles() -> ServiceRoles {
    serde_json::from_value(json!({
        "clerk": {"actorKind": "human", "accessProfiles": {"breg": ["operator"]}},
        "form-intake": {"actorKind": "service", "accessProfiles": {"flow": ["intake"]}},
        "well-reporter": {"actorKind": "service", "accessProfiles": {"breg": ["well-reporter"]}},
    }))
    .unwrap()
}

fn register(name: &str) -> Register {
    Register {
        name: name.into(),
        model: json!({
            "registryId": name, "revision": REGISTER, "requiresPostgis": false,
            "recordTypes": [{
                "id": "well", "route": "wells", "primaryDataset": "all-wells",
                "fields": [{"id": "well-code", "encrypted": false}],
            }],
            "actions": [{
                "id": "add-report", "revision": ACTION, "execution": {"mode": "immediate"},
                "inputs": [{"id": "well-code", "apiName": "wellCode"}],
                "plan": {"effects": [{
                    "id": "well", "operation": "create",
                    "target": {"recordType": "well", "binding": {"kind": "create"}},
                }]},
            }],
        }),
        claims: json!({"principalClaims": ["registry_principal"], "purposeRequired": true}),
        package_version: 1,
    }
}

fn register_connection(project: &str) -> Connection {
    Connection {
        provider: format!("breg.{project}"),
        contract_digest: CONTRACT.into(),
        contract: json!({"operations": {"add": [{
            "activity": "run-registry-action",
            "recipient": project,
            "settings": {"action": "add-report"},
            "inputs": {"code": {"type": "string"}},
            "outputs": {"status": {"type": "code"}, "well": {"type": "reference"}},
            "native": {
                "project": project, "revision": REGISTER, "actionRevision": ACTION,
                "inputs": {"code": "wellCode"}, "outputs": {}, "effects": ["well"],
            },
        }]}}),
    }
}

fn form() -> Connection {
    Connection {
        provider: "service.report-a-well".into(),
        contract_digest: CONTRACT.into(),
        contract: json!({"requests": {}}),
    }
}

fn laboratory() -> Connection {
    Connection {
        provider: "external.laboratory".into(),
        contract_digest: CONTRACT.into(),
        contract: json!({"operations": {"lookup": [{
            "activity": "call-external",
            "recipient": "water-laboratory",
            "settings": {"version": "1"},
            "maximumResponseBytes": 4096,
        }]}}),
    }
}

fn flow(connections: Vec<(&str, Connection)>, products: Value) -> Flow {
    Flow {
        name: "flows".into(),
        manifest: json!({"processes": {"report": {
            "callers": {"machine": {"roles": ["form-intake"]}},
            "asService": {"role": "well-reporter", "products": products},
        }}}),
        connections: connections
            .into_iter()
            .map(|(alias, connection)| (alias.to_owned(), connection))
            .collect(),
        package_digest: PACKAGE.into(),
    }
}

fn wells_with_flow() -> Facts {
    Facts {
        registers: vec![register("wells")],
        flows: vec![flow(
            vec![("form", form()), ("wells", register_connection("wells"))],
            json!(["wells"]),
        )],
        roles: roles(),
    }
}

fn without_a_register() -> Facts {
    let mut facts = Facts {
        registers: Vec::new(),
        flows: vec![flow(
            vec![("form", form()), ("laboratory", laboratory())],
            json!(["laboratory"]),
        )],
        roles: roles(),
    };
    facts.roles.insert(
        "well-reporter".into(),
        serde_json::from_value(json!({
            "actorKind": "service", "accessProfiles": {"laboratory": ["lookup"]},
        }))
        .unwrap(),
    );
    facts
}

/// An answer that each question accepts.
fn answers(facts: &Facts) -> Value {
    let mut answers = json!({"apiVersion": ANSWERS_API_VERSION, "kind": ANSWERS_KIND});
    for question in questions(facts) {
        let name = question.pointer.rsplit('/').next().unwrap();
        let answer = match &question.kind {
            Kind::Text | Kind::Client => json!(format!("urn:example:{name}")),
            Kind::Id => json!("water-office"),
            Kind::Url => json!(format!("https://{name}.example.test")),
            Kind::File => json!(format!("/etc/office/{name}")),
            Kind::Listen => json!("127.0.0.1:8080"),
            Kind::Server => json!("database.example.test:5432"),
            Kind::Days => json!(30),
            Kind::Networks => json!([]),
            Kind::OneOf(names) => json!(names.last().unwrap()),
        };
        set(&mut answers, &question.pointer, answer);
    }
    answers
}

/// The answers as the reader decodes them, without the header.
fn decoded(answers: &Value) -> InstallationAnswers {
    let mut members = answers.clone();
    let object = members.as_object_mut().unwrap();
    object.remove("apiVersion");
    object.remove("kind");
    serde_json::from_value(members).unwrap()
}

fn set(document: &mut Value, pointer: &str, value: Value) {
    let mut at = document;
    for segment in pointer.split('/').skip(1) {
        if !at.is_object() {
            *at = json!({});
        }
        at = &mut at[segment];
    }
    *at = value;
}

fn place() -> Place<'static> {
    Place {
        folder: Path::new("/srv/wells"),
        version: 1,
    }
}

fn pointers(facts: &Facts) -> Vec<String> {
    questions(facts)
        .into_iter()
        .map(|question| question.pointer)
        .collect()
}

#[test]
fn a_register_with_a_flow_asks_only_what_an_operator_knows() {
    assert_eq!(
        pointers(&wells_with_flow()),
        [
            "/office/name",
            "/office/environment",
            "/database/server",
            "/database/authorityFile",
            "/signIn/issuer",
            "/signIn/algorithm",
            "/signIn/keysFile",
            "/signIn/clients/clerk",
            "/signIn/clients/form-intake",
            "/signIn/clients/well-reporter",
            "/registers/wells/listen",
            "/registers/wells/audience",
            "/registers/wells/url",
            "/registers/wells/auditRetentionDays",
            "/flows/flows/listen",
            "/flows/flows/audience",
            "/flows/flows/releasedBy",
            "/flows/flows/retention/contentDays",
            "/flows/flows/retention/historyDays",
            "/flows/flows/retention/auditListDays",
            "/flows/flows/retention/backupDays",
        ]
    );
}

#[test]
fn a_service_without_a_register_asks_for_the_system_outside() {
    let asked = pointers(&without_a_register());
    assert!(asked.contains(&"/flows/flows/outside/laboratory/url".to_owned()));
    assert!(asked.contains(&"/flows/flows/outside/laboratory/networks".to_owned()));
    assert!(!asked.contains(&"/signIn/algorithm".to_owned()));
    // The laboratory gives no client in this sign-in service.
    assert!(!asked.contains(&"/signIn/clients/well-reporter".to_owned()));
}

#[test]
fn the_template_holds_each_question_once_above_an_empty_value() {
    let facts = wells_with_flow();
    let questions = questions(&facts);
    let text = template(&questions);
    for question in &questions {
        assert_eq!(text.matches(&question.text).count(), 1, "{}", question.text);
    }
    for parent in ["office:", "database:", "signIn:", "registers:", "flows:"] {
        let count = text.lines().filter(|line| *line == parent).count();
        assert_eq!(count, 1, "{parent}\n{text}");
    }
    assert!(text.contains(
        "  flows:\n    # IP address and port that Flow listens on. Your proxy ends TLS in front of it.\n    listen:\n"
    ));
    // Each time says what is deleted, and none proposes a number.
    for (_, text) in RETENTION {
        assert!(text.contains("delete"), "{text}");
        assert!(!text.contains(|c: char| c.is_ascii_digit()), "{text}");
    }
}

#[test]
fn a_name_that_yaml_reads_as_another_value_is_quoted() {
    assert_eq!(key("no"), "\"no\"");
    assert_eq!(key("clerk"), "clerk");
}

#[test]
fn an_empty_a_missing_and_an_unknown_answer_are_named() {
    let facts = wells_with_flow();
    let questions = questions(&facts);
    let mut given = answers(&facts);
    assert!(check_answers(&questions, &given).is_empty());

    given["office"]["name"] = Value::Null;
    given["database"].as_object_mut().unwrap().remove("server");
    given["flows"]["flow"] = json!({"listen": "127.0.0.1:1"});
    let found = check_answers(&questions, &given);
    let found: Vec<_> = found
        .iter()
        .map(|problem| (problem.pointer.as_str(), problem.message.as_str()))
        .collect();
    assert_eq!(found.len(), 3, "{found:?}");
    assert_eq!(found[0].0, "/office/name");
    assert!(found[0]
        .1
        .starts_with("This question has no answer: Short name"));
    assert_eq!(found[1].0, "/database/server");
    assert!(found[1]
        .1
        .starts_with("This question is not in the file: Host"));
    assert_eq!(
        found[2],
        ("/flows/flow", "The service does not ask for this.")
    );
}

#[test]
fn an_answer_of_the_wrong_form_is_refused_without_its_value() {
    let facts = wells_with_flow();
    let questions = questions(&facts);
    for (pointer, wrong) in [
        ("/office/name", json!("Water Office")),
        ("/database/server", json!("postgresql://admin:word@host/db")),
        ("/database/authorityFile", json!("ca.pem")),
        ("/signIn/issuer", json!("sign-in.example.test")),
        ("/signIn/algorithm", json!("HS256")),
        ("/registers/wells/listen", json!("8080")),
        ("/flows/flows/releasedBy", json!("clerk")),
        ("/flows/flows/retention/contentDays", json!(0)),
        ("/flows/flows/retention/contentDays", json!("30")),
    ] {
        let mut given = answers(&facts);
        set(&mut given, pointer, wrong.clone());
        let found = check_answers(&questions, &given);
        assert_eq!(found.len(), 1, "{pointer}: {found:?}");
        assert_eq!(found[0].pointer, pointer);
        let said = format!("{} {}", found[0].message, found[0].action);
        if let Some(wrong) = wrong.as_str().filter(|wrong| wrong.len() > 4) {
            assert!(!said.contains(wrong), "{said}");
        }
    }
}

#[test]
fn a_register_with_a_flow_gets_its_files() {
    let facts = wells_with_flow();
    let files = documents(&facts, &decoded(&answers(&facts)), place()).unwrap();
    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "flows/installation.yaml",
            "flows/runtime.yaml",
            "wells/runtime-test.yaml",
            "wells/runtime.yaml",
        ]
    );

    let live = &files["wells/runtime.yaml"];
    assert_eq!(live["identity"]["databaseId"], "registry_wells");
    assert_eq!(live["database"]["roles"]["runtime"], "registry_wells_run");
    assert_eq!(
        live["package"]["root"],
        "/srv/wells/versions/1/wells/build/package"
    );
    let issuer = &live["authentication"]["oidc"]["issuers"]["main"];
    // The intake of the flow has no access profile at the register.
    assert_eq!(
        issuer["allowedClients"],
        json!(["urn:example:clerk", "urn:example:well-reporter"])
    );
    let test = &files["wells/runtime-test.yaml"];
    assert_eq!(test["identity"]["databaseId"], "registry_wells_test");
    assert_eq!(
        test["package"]["root"],
        "/srv/wells/versions/1/wells/test-package"
    );
    assert_ne!(
        test["database"]["runtimeUrlRef"],
        live["database"]["runtimeUrlRef"]
    );
    assert_ne!(test["audit"]["path"], live["audit"]["path"]);

    let runtime = &files["flows/runtime.yaml"];
    assert_eq!(runtime["package"]["expectedDigest"], PACKAGE);
    assert_eq!(runtime["service"], "/srv/wells/versions/1/service.yaml");
    assert_eq!(runtime["retention"]["payloadSeconds"], 30 * 86_400);
    assert_eq!(
        runtime["clients"].as_object().unwrap().len(),
        1,
        "nobody releases a blocked run"
    );

    let wells = &files["flows/installation.yaml"]["providers"]["wells"];
    assert_eq!(
        wells["contractRef"],
        "secret:file/contract-wells-3333333333333333"
    );
    assert_eq!(wells["endpoint"], "https://url.example.test");
    let operation = &wells["operations"]["add"];
    assert_eq!(operation["role"], "well-reporter");
    assert_eq!(operation["profile"], "well-reporter");
    assert_eq!(operation["tokenRef"], "secret:file/token-wells");
}

#[test]
fn a_releaser_may_read_and_release_requests() {
    let facts = wells_with_flow();
    let mut given = answers(&facts);
    set(
        &mut given,
        "/flows/flows/releasedBy",
        json!("well-reporter"),
    );
    let files = documents(&facts, &decoded(&given), place()).unwrap();
    let client = &files["flows/runtime.yaml"]["clients"]["urn:example:well-reporter"];
    assert_eq!(
        client["scopes"],
        json!({"flow:all": "read-all", "flow:reconcile": "reconcile"})
    );
}

#[test]
fn two_roles_of_a_flow_need_two_clients() {
    let facts = wells_with_flow();
    let mut given = answers(&facts);
    set(
        &mut given,
        "/flows/flows/releasedBy",
        json!("well-reporter"),
    );
    set(&mut given, "/signIn/clients/well-reporter", json!("intake"));
    set(&mut given, "/signIn/clients/form-intake", json!("intake"));
    let found = documents(&facts, &decoded(&given), place()).unwrap_err();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].pointer, "/products/flow/projects/flows");
}

#[test]
fn a_service_without_a_register_gets_the_files_of_its_flow() {
    let facts = without_a_register();
    let mut given = answers(&facts);
    set(
        &mut given,
        "/flows/flows/outside/laboratory/networks",
        json!(["10.0.0.0/8"]),
    );
    let files = documents(&facts, &decoded(&given), place()).unwrap();
    assert_eq!(files.len(), 2);
    let laboratory = &files["flows/installation.yaml"]["providers"]["laboratory"];
    assert_eq!(laboratory["audience"], "water-laboratory");
    let operation = &laboratory["operations"]["lookup"];
    assert_eq!(operation["profile"], "lookup");
    assert!(operation.get("tokenRef").is_none());
    assert_eq!(
        operation["variants"][0]["external"]["allowedPrivateCidrs"],
        json!(["10.0.0.0/8"])
    );
    assert!(tokens(&facts).is_empty());
}

#[test]
fn several_registers_are_told_apart_by_the_name_of_their_project() {
    let mut facts = Facts {
        registers: vec![register("wells"), register("owners")],
        flows: vec![flow(
            vec![
                ("wells", register_connection("wells")),
                ("owners", register_connection("owners")),
            ],
            json!(["wells", "owners"]),
        )],
        roles: roles(),
    };
    facts.roles = serde_json::from_value(json!({
        "clerk": {"actorKind": "human", "accessProfiles": {"owners": ["operator"]}},
        "form-intake": {"actorKind": "service", "accessProfiles": {"flow": ["intake"]}},
        "well-reporter": {
            "actorKind": "service",
            "accessProfiles": {"wells": ["report"], "owners": ["look-up"]},
        },
    }))
    .unwrap();
    let mut given = answers(&facts);
    set(
        &mut given,
        "/registers/owners/url",
        json!("https://owners.example.test"),
    );
    let files = documents(&facts, &decoded(&given), place()).unwrap();
    let providers = &files["flows/installation.yaml"]["providers"];
    assert_eq!(providers["wells"]["operations"]["add"]["profile"], "report");
    assert_eq!(
        providers["owners"]["operations"]["add"]["profile"],
        "look-up"
    );
    assert_eq!(
        providers["owners"]["endpoint"],
        "https://owners.example.test"
    );
    let clients = |register: &str| {
        files[&format!("{register}/runtime.yaml")]["authentication"]["oidc"]["issuers"]["main"]
            ["allowedClients"]
            .clone()
    };
    assert_eq!(clients("wells"), json!(["urn:example:well-reporter"]));
    assert_eq!(
        clients("owners"),
        json!(["urn:example:clerk", "urn:example:well-reporter"])
    );
}

#[test]
fn what_cannot_be_prepared_is_refused_at_its_project() {
    let mut facts = wells_with_flow();
    let given = answers(&facts);
    facts.registers[0].claims["principalClaims"] = json!(["sub", "registry_principal"]);
    let found = documents(&facts, &decoded(&given), place()).unwrap_err();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].pointer, "/products/breg/projects/wells");

    let mut facts = wells_with_flow();
    let mut letter = register_connection("letters");
    letter.provider = "messaging.letters".into();
    facts.flows[0].connections.insert("letters".into(), letter);
    let found = documents(&facts, &decoded(&given), place()).unwrap_err();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].message.contains("messaging"),
        "{}",
        found[0].message
    );
}

#[test]
fn the_name_of_a_database_fits_with_its_logins() {
    assert_eq!(database("well-reports"), "registry_well_reports");
    let long = "a".repeat(63);
    let longer = format!("{}b", "a".repeat(62));
    assert!(format!("{}_owner", database(&long)).len() <= 63);
    assert_ne!(database(&long), database(&longer));
}

#[test]
fn a_new_version_keeps_what_only_the_operator_changed() {
    let written = json!({"a": 1, "b": {"c": 1, "gone": 1}, "list": [1]});
    let standing = json!({"a": 5, "b": {"c": 1, "gone": 1}, "list": [1], "added": true});
    let needed = json!({"a": 1, "b": {"c": 2}, "list": [1, 2]});
    assert_eq!(
        merge(&written, &standing, &needed).unwrap(),
        json!({"a": 5, "b": {"c": 2}, "list": [1, 2], "added": true})
    );
}

#[test]
fn a_place_that_both_changed_is_named() {
    let written = json!({"a": {"b": 1}, "c": [1]});
    let standing = json!({"a": {"b": 2}, "c": [2]});
    let needed = json!({"a": {"b": 3}, "c": [3]});
    assert_eq!(
        merge(&written, &standing, &needed).unwrap_err(),
        ["/a/b", "/c"]
    );
    // Both made the same change.
    assert_eq!(merge(&written, &needed, &needed).unwrap(), needed);
}

#[test]
fn every_secret_that_a_file_needs_is_found() {
    let facts = wells_with_flow();
    let files = documents(&facts, &decoded(&answers(&facts)), place()).unwrap();
    let names = |file: &str| references(&files[file]).into_iter().collect::<Vec<_>>();
    assert_eq!(
        names("wells/runtime.yaml"),
        [
            "audit-key",
            "cursor-key",
            "database-authority",
            "migration-url-live",
            "runtime-url-live"
        ]
    );
    assert_eq!(
        names("flows/runtime.yaml"),
        [
            "audit-key",
            "database-authority",
            "migration-url",
            "runtime-url",
            "sign-in-keys"
        ]
    );
}

#[test]
fn the_first_version_is_installed_from_nothing() {
    let facts = wells_with_flow();
    let text = steps(&facts, place(), None);
    assert!(!text.contains("--baseline-package"));
    assert!(!text.contains("--prior"));
    assert!(text.contains("bregctl apply --initial"));
    assert!(text.contains("--file /srv/wells/keys/flows/database.sql"));
    assert!(text.contains("/srv/wells/keys/flows/token-wells"));
    assert!(text.contains("Before it expires"));
    let register = text.find("Install the register wells").unwrap();
    assert!(register < text.find("Install the flow flows").unwrap());
}

fn previous() -> Previous {
    Previous {
        version: 1,
        registers: BTreeMap::from([("wells".into(), 1)]),
        flows: BTreeSet::from(["flows".into()]),
    }
}

#[test]
fn a_change_of_a_register_first_lets_every_request_end() {
    let mut facts = wells_with_flow();
    facts.registers[0].package_version = 2;
    let place = Place {
        version: 2,
        ..place()
    };
    let text = steps(&facts, place, Some(&previous()));
    let open = text.find("inventory.open").unwrap();
    assert!(text.contains("--runtime /srv/wells/versions/1/flows/runtime.yaml plan"));
    assert!(open < text.find("Install the register wells").unwrap());
    // The active package is that of version 1 until version 2 is applied.
    assert!(text.contains(
        "bregctl apply --runtime-config /srv/wells/versions/1/wells/runtime.yaml --package /srv/wells/versions/2/wells/build/package"
    ));
    assert!(text.contains("--baseline-package /srv/wells/versions/1/wells/build/package"));
    assert!(!text.contains("--prior"));
    assert!(!text.contains("psql"));
}

#[test]
fn a_change_of_the_flow_alone_lets_open_requests_go_on() {
    let facts = wells_with_flow();
    let place = Place {
        version: 2,
        ..place()
    };
    let text = steps(&facts, place, Some(&previous()));
    assert!(!text.contains("Let every open request end"));
    assert!(text.contains("The register itself has not changed."));
    assert!(!text.contains("bregctl"));
    assert!(text.contains("--prior-installation /srv/wells/versions/1/flows/installation.yaml"));
    assert!(text.contains("serve --prior /srv/wells/versions/1/flows/runtime.yaml"));
}

#[test]
fn a_program_that_the_service_dropped_is_named() {
    let facts = wells_with_flow();
    let mut before = previous();
    before.registers.insert("pumps".into(), 1);
    let place = Place {
        version: 2,
        ..place()
    };
    let text = steps(&facts, place, Some(&before));
    assert_eq!(text.matches("Stop pumps").count(), 1);
    assert!(!text.contains("Stop wells"));
}

#[test]
fn the_sign_in_list_names_each_client_with_its_programs() {
    let facts = wells_with_flow();
    let text = sign_in(&facts, &decoded(&answers(&facts)));
    let rows: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("| `"))
        .collect();
    assert_eq!(
        rows,
        [
            "| `urn:example:clerk` | clerk | wells | `urn:example:audience` | What `wells/identity-facts.yaml` lists for the access profile `operator` |",
            "| `urn:example:well-reporter` | well-reporter | wells | `urn:example:audience` | What `wells/identity-facts.yaml` lists for the access profile `well-reporter` |",
            "| `urn:example:form-intake` | form-intake | flows | `urn:example:audience` | The scopes `flow:own`, `flow:result`, `flow:start` |",
        ]
    );
}
