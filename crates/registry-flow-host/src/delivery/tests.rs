// SPDX-License-Identifier: Apache-2.0
use super::*;

fn pin() -> String {
    format!("sha256:{}", "a".repeat(64))
}

#[test]
fn independent_activities_take_only_their_own_authority() {
    let policy = json!({"id":"reports","version":"4","digest":pin()});
    let directory = json!({"entriesRef":"secret:file/readers","entriesDigest":pin()});
    let variants = [
        json!({"type":"render","packageDigest":pin(),"data":{"name":"holder","items":"members"}}),
        json!({"type":"store","policy":policy,"custodian":"institution","contentRole":"letter"}),
        json!({"type":"store","policy":policy,"custodian":"institution","contentRole":"evidence","fileField":"proof"}),
        json!({"type":"grant","policy":policy,"custodian":"institution","directory":directory}),
        json!({"type":"grant","policy":policy,"custodian":"institution","documentRole":"stored"}),
        json!({"type":"message","transport":"smtp","directory":directory,"data":{"due":"deadline"}}),
        json!({"type":"message","transport":"sms-reports","directory":directory,"data":{"document":"document"},
            "access":{"grantRole":"access","documentRole":"stored","policy":policy,"custodian":"institution","expiryHours":48}}),
    ];
    for mut config in variants {
        assert!(serde_json::from_value::<Config>(config.clone()).is_ok());
        config["destination"] = json!("caller-supplied");
        assert!(serde_json::from_value::<Config>(config).is_err());
    }
}

#[test]
fn delivery_pin_keeps_the_reviewed_kind_and_optional_fields() {
    let config: Config = serde_json::from_value(json!({
        "type":"store","policy":{"id":"reports","version":"4","digest":pin()},
        "custodian":"institution","contentRole":"letter"
    }))
    .unwrap();
    let bytes =
        registry_platform_canonical_json::canonicalize_json(&config.pin_value().unwrap()).unwrap();
    assert_eq!(
        bytes,
        format!(r#"{{"contentRole":"letter","custodian":"institution","fileField":null,"kind":"store","policy":{{"digest":"{}","id":"reports","version":"4"}}}}"#, pin()).as_bytes()
    );
}

#[test]
fn no_raw_address_or_unreviewed_input_can_cross_the_projection() {
    let map: Projection =
        serde_json::from_value(json!({"name":"holder","children":"dependentRows"})).unwrap();
    let data =
        json!({"holder":"M","dependentRows":[{"value":7}],"issuedAt":"2000-02-02T00:00:00Z"});
    assert_eq!(
        project(&map, &data, &["issuedAt"]).unwrap(),
        json!({"name":"M","children":[{"value":7}]})
    );
    let mut extra = data.clone();
    extra["phone"] = json!("forbidden");
    assert!(project(&map, &extra, &["issuedAt"]).is_err());
    assert!(project(&map, &data, &["application"]).is_err());
}

#[test]
fn a_value_that_the_step_left_out_is_left_out_of_the_template() {
    let map: Projection = serde_json::from_value(json!({"name":"holder","reason":"note"})).unwrap();
    let data = json!({"to":"person@example.test","holder":"M"});
    assert_eq!(project(&map, &data, &["to"]).unwrap(), json!({"name":"M"}));
    let nothing = Projection::new();
    let only = json!({"to":"person@example.test"});
    assert_eq!(project(&nothing, &only, &["to"]).unwrap(), json!({}));
}

#[test]
fn an_address_is_one_mailbox_or_one_number_of_the_right_channel() {
    use directory::{address, carries};
    let email = address("person@example.test").unwrap();
    let phone = address("+15555550100").unwrap();
    for channel in [Transport::Smtp, Transport::Email] {
        assert!(carries(channel, &email) && !carries(channel, &phone));
    }
    for channel in [Transport::Sms, Transport::SmsReports] {
        assert!(carries(channel, &phone) && !carries(channel, &email));
    }
    let written = registry_flow_core::recovery::is_an_address;
    assert!(written("person@example.test") && written("+15555550100"));
    for other in [
        "",
        " ",
        "licensing-office",
        "0555 550 100",
        "+0555550100",
        "+1",
        "+1555555010012345",
        "person@example",
        "person@.test",
        "person@example.test.",
        "<person@example.test>",
        "one@two@example.test",
        "one@example.test,two@example.test",
        "\"person\"@example.test",
        "\\person@example.test",
        "one@example.test two@example.test",
        "person@example.test\r\nBcc: other@example.test",
    ] {
        assert!(address(other).is_none(), "{other:?}");
        assert!(!written(other), "the check lets {other:?} through");
    }
    let long = format!("{}@example.test", "a".repeat(242));
    assert!(address(&long).is_none() && !written(&long));
    assert!(address(&long[1..]).is_some() && written(&long[1..]));
}

#[test]
fn a_message_without_a_recipient_says_why_and_never_repeats_the_address() {
    use directory::recipient;
    for nothing in [None, Some(""), Some("  ")] {
        assert_eq!(recipient(nothing, Transport::Smtp), Err("no-address"));
    }
    for (given, channel) in [
        ("person@example,test", Transport::Smtp),
        ("+15555550100", Transport::Email),
        ("person@example.test", Transport::Sms),
        ("555 0100", Transport::Sms),
    ] {
        assert_eq!(recipient(Some(given), channel), Err("invalid-address"));
    }
    // A space at either end is no part of the address.
    for given in ["person@example.test", " person@example.test\n"] {
        let found = recipient(Some(given), Transport::Smtp);
        assert_eq!(
            found,
            Ok(registry_notifications_client::Recipient::Email(
                "person@example.test".into()
            ))
        );
    }
}

/// The check knows no transport, so the host refuses the wrong kind.
#[test]
fn the_host_refuses_a_written_address_that_its_transport_cannot_reach() {
    let config = |transport: &str| -> Config {
        serde_json::from_value(json!({"type":"message","transport":transport})).unwrap()
    };
    let constant = json!({"type":"string","maximumLength":254,"constant":true});
    for (to, fits, not) in [
        ("office@example.test", "smtp", "sms"),
        ("+15555550100", "sms-reports", "email"),
    ] {
        let to = format!(r#"value="{to}""#);
        let (step, op) = tell(&to, constant.clone(), json!({}));
        assert!(!config(fits).misses_the_address(&op, &step), "{to}");
        assert!(config(not).misses_the_address(&op, &step), "{to}");
    }
    // The operator's list gives the address of an office.
    let (step, op) = tell(r#"value="licensing-office""#, constant, json!({}));
    assert!(!config("smtp").misses_the_address(&op, &step));
}

#[test]
fn authorized_identity_is_unique_and_grant_only_needs_no_phone() {
    let row = json!({"process":"submit","issuer":"https://issuer.example","subject":"worker","application":"ABC","selector":"attorney","recipient":"rep"});
    let identity = json!({"issuer":"https://issuer.example","subject":"worker"});
    let select = |entries: Value, caller: &Value| {
        directory::select(entries, "submit", caller, "ABC", "attorney")
    };
    assert!(select(json!([row]), &identity).unwrap().address.is_none());
    assert!(select(json!([row, row]), &identity).is_err());
    assert!(select(
        json!([row]),
        &json!({"issuer":"https://other.example","subject":"worker"})
    )
    .is_err());
    let mut other = row.clone();
    other["process"] = json!("elsewhere");
    assert!(select(json!([other]), &identity).is_err());
}

#[test]
fn same_operation_does_not_authorize_another_step_or_an_unselected_field() {
    let source = Source {
        role: "paper".into(),
        step: "original".into(),
        operation: "press.compose".into(),
        fields: BTreeMap::from([("content".into(), "content".into())]),
        required_fields: BTreeSet::new(),
    };
    let mut r = Invocation {
        run: uuid::Uuid::new_v4(),
        step: "keep".into(),
        operation: "archive.save".into(),
        operation_key: pin(),
        destination: "records".into(),
        audience: "urn:records".into(),
        service_role: "employee".into(),
        binding_revision: pin(),
        call: json!({"values":{"content":"opaque"}}),
        protected: json!({"roles":{"paper":"original.content"},"steps":{
            "original":{"operation":"press.compose","output":{"content":"opaque","other":"opaque"}},
            "copy":{"operation":"press.compose","output":{"content":"opaque"}}
        }}),
        deadline_seconds: None,
    };
    assert!(source.entry(&r).is_ok());
    for name in ["original.other", "copy.content", "original.", "copy.other"] {
        r.protected["roles"]["paper"] = json!(name);
        assert!(source.entry(&r).is_err());
    }
}

#[test]
fn event_directory_rejects_another_source_or_application() {
    let row = json!({"process":"submit","source":"licences","objectType":"case","application":"ABC","selector":"attorney","recipient":"rep"});
    let event = json!({"source":"licences","objectType":"case"});
    let select = |app: &str, origin: &Value| {
        directory::select(json!([row]), "submit", origin, app, "attorney")
    };
    assert!(select("ABC", &event).is_ok());
    assert!(select("XYZ", &event).is_err());
    assert!(select("ABC", &json!({"source":"other","objectType":"case"})).is_err());
}

#[test]
fn a_row_says_where_the_recipient_signs_in() {
    let row = json!({"process":"submit","issuer":"https://issuer.example","subject":"worker","application":"ABC","selector":"attorney","recipient":"rep"});
    let identity = json!({"issuer":"https://issuer.example","subject":"worker"});
    let reader = |issuer: Option<Value>| {
        let mut row = row.clone();
        if let Some(issuer) = issuer {
            row["recipientSignInIssuer"] = issuer;
        }
        directory::select(json!([row]), "submit", &identity, "ABC", "attorney")
            .and_then(|row| row.reader())
    };
    let named = reader(Some(json!("https://people.example"))).unwrap();
    assert_eq!(named.subject.as_str(), "rep");
    assert_eq!(named.kind, registry_documents_client::ActorKind::Human);
    assert_eq!(
        named.sign_in_issuer.unwrap().as_str(),
        "https://people.example"
    );
    // Flow does not guess the issuer of a row that leaves it out.
    assert!(reader(None).unwrap().sign_in_issuer.is_none());
    for wrong in [json!("the city"), json!(""), json!(7)] {
        assert!(reader(Some(wrong.clone())).is_err(), "{wrong}");
    }
}

#[test]
fn the_active_list_adds_only_a_missing_sign_in_issuer() {
    let document = uuid::Uuid::from_u128(1);
    let version = uuid::Uuid::from_u128(2);
    let row = json!({"process":"submit","issuer":"https://issuer.example","subject":"worker","application":"ABC","selector":"attorney","recipient":"rep","document":document,"version":version});
    let entry = |changes: &[(&str, Value)]| -> directory::Entry {
        let mut row = row.clone();
        for (name, value) in changes {
            row[*name] = value.clone();
        }
        serde_json::from_value(row).unwrap()
    };
    let people = ("recipientSignInIssuer", json!("https://people.example"));
    let with_issuer = std::slice::from_ref(&people);
    let other = ("recipientSignInIssuer", json!("https://other.example"));
    let issuer = |row: Result<directory::Entry>| {
        let reader = row.unwrap().reader().unwrap();
        assert_eq!(reader.subject.as_str(), "rep");
        reader.sign_in_issuer.map(|issuer| issuer.to_string())
    };
    let named = Some("https://people.example".to_owned());
    assert_eq!(
        issuer(entry(&[]).completed_by(Ok(entry(with_issuer)))),
        named
    );
    // The list that the run pinned decides, wherever it says something.
    assert_eq!(
        issuer(entry(with_issuer).completed_by(Ok(entry(&[other])))),
        named
    );
    for change in [
        ("recipient", json!("somebody-else")),
        ("recipientIssuer", json!("https://other.example")),
        ("document", json!(version)),
        ("version", json!(document)),
    ] {
        let active = entry(&[people.clone(), change]);
        assert_eq!(issuer(entry(&[]).completed_by(Ok(active))), None);
    }
    assert_eq!(issuer(entry(&[]).completed_by(Err(Error::Denied))), None);
    // An unreadable list is no answer.
    assert!(matches!(
        entry(&[]).completed_by(Err(Error::Unavailable)),
        Err(Error::Unavailable)
    ));
}

#[test]
fn a_plan_names_the_rows_that_do_not_say_where_a_person_signs_in() {
    let row = |application: &str, recipient: &str, issuer: Option<&str>| {
        let mut row = json!({"process":"submit","issuer":"https://issuer.example","subject":"worker",
            "application":application,"selector":"applicant","recipient":recipient});
        if let Some(issuer) = issuer {
            row["recipientSignInIssuer"] = json!(issuer);
        }
        row
    };
    let people = "https://people.example";
    let mut other = row("C", "cara", None);
    other["selector"] = json!("employer");
    let read = |rows: Value| directory::listed(rows, "submit", "applicant").unwrap();
    let grant = || {
        read(json!([
            row("A", "ada", Some(people)),
            other,
            row("B", "ben", None)
        ]))
    };
    let notice = |issuer| {
        read(json!([
            row("B", "ben", None),
            row("A", "ada", issuer),
            // Another case of the same person, which no other list names.
            row("D", "ada", None)
        ]))
    };
    // Rows are counted in the file, so a row for another step has its place.
    let report = unnamed("submit", &[("access", grant()), ("notify", notice(None))]);
    assert_eq!(
        json!(report),
        json!([
            {"process":"submit","step":"access","rows":[3]},
            {"process":"submit","step":"notify","rows":[1,2,3],"namedInAnotherList":[2]},
        ])
    );
    for word in ["ada", "ben", "worker", "example"] {
        assert!(!json!(report).to_string().contains(word), "{word}");
    }
    let complete = read(json!([row("A", "ada", Some(people))]));
    assert!(unnamed("submit", &[("access", complete)]).is_empty());
}

#[test]
fn an_active_list_does_not_change_what_a_step_pins() {
    let config = |name: &str| -> Config {
        serde_json::from_value(json!({"type":"grant",
            "policy":{"id":"reports","version":"4","digest":pin()},"custodian":"institution",
            "directory":{"entriesRef":format!("secret:file/{name}"),"entriesDigest":pin()}}))
        .unwrap()
    };
    let mut pinned = config("earlier");
    let before = pinned.pin_value().unwrap();
    pinned.follow(&config("active"));
    assert_eq!(pinned.pin_value().unwrap(), before);
    let Config::Grant { directory, .. } = &pinned else {
        panic!("a grant stays a grant");
    };
    assert!(directory.as_ref().unwrap().current.is_some());
}

#[test]
fn an_earlier_installation_takes_missing_sign_in_issuers_from_the_active_one() {
    use crate::installation::Installation;
    let installation = |list: &str, readers: Value| -> Installation {
        let step = |selector: &str| {
            json!({"settings":{"selector":selector},"delivery":{"type":"grant",
            "policy":{"id":"reports","version":"4","digest":pin()},"custodian":"institution",
            "directory":{"entriesRef":format!("secret:file/{list}-{selector}"),"entriesDigest":pin()}}})
        };
        serde_json::from_value(json!({
            "secretProviders":{"environment":{}}, "hooks":{},
            "providers":{"store":{"provider":"documents.municipal","contractRef":"secret:env/EXPORT",
                "expectedDigest":pin(),"operations":{"grant":{"role":"worker","profile":"custodian",
                    "attemptTimeoutMilliseconds":1000,"tokenRef":"secret:env/ACCESS",
                    "variants":[step("applicant"),step(list)]}}}},
            "publication":{"renderPackageDigest":pin(),
                "documentPolicy":{"id":"reports","version":"4","digest":pin()},"custodian":"desk",
                "contactsRef":"secret:env/CONTACTS","contactsDigest":pin(),"budgetSeconds":60,
                "readers":readers}
        }))
        .unwrap()
    };
    let person = |recipient: &str, issuer: Option<&str>| {
        let mut reader = json!({"recipient":recipient,"contact":"mail"});
        if let Some(issuer) = issuer {
            reader["recipientSignInIssuer"] = json!(issuer);
        }
        reader
    };
    let mut earlier = installation(
        "earlier",
        json!({"office":person("ada", None),"relief":person("ben", None),
            "counter":person("cara", Some("https://first.example"))}),
    );
    let active = installation(
        "active",
        json!({"office":person("ada", Some("https://people.example")),
            "relief":person("dan", Some("https://people.example")),
            "counter":person("cara", Some("https://second.example"))}),
    );
    earlier.follow_sign_in_issuers(&active);

    let readers = &earlier.publication.as_ref().unwrap().readers;
    let issuer = |name: &str| {
        let reader = &readers[&LocalId::new(name).unwrap()];
        reader
            .recipient_sign_in_issuer
            .as_ref()
            .map(ToString::to_string)
    };
    assert_eq!(issuer("office").as_deref(), Some("https://people.example"));
    // Another person has that name now, and an issuer that is there stays.
    assert_eq!(issuer("relief"), None);
    assert_eq!(issuer("counter").as_deref(), Some("https://first.example"));

    let store = &earlier.providers[&LocalId::new("store").unwrap()];
    let variants = store.operations.values().next().unwrap();
    let lists: Vec<_> = variants
        .variants
        .iter()
        .flatten()
        .map(|variant| match &variant.delivery {
            Some(Config::Grant { directory, .. }) => directory.as_ref().unwrap().current.is_some(),
            _ => panic!("every step of this installation gives access"),
        })
        .collect();
    // Only the step with the same reviewed settings reads the active list.
    assert_eq!(lists, [true, false]);
}

/// Every access names the issuer of the reader's access token. The two formats differ only
/// in what a list may leave out.
#[test]
fn a_list_of_readers_says_where_each_of_them_signs_in() {
    let secrets = tempfile::tempdir().unwrap();
    let resolver = SecretResolver::new(
        [registry_platform_config::SecretProvider::File],
        secrets.path(),
    )
    .unwrap();
    let row = |issuer: Option<&str>| {
        let mut row = json!({"process":"submit","issuer":"https://services.example","subject":"desk",
            "application":"ABC","selector":"lawyer","recipient":"mara"});
        if let Some(issuer) = issuer {
            row["recipientIssuer"] = json!(issuer);
        }
        row
    };
    let check = |rows: Value, selector: &str| {
        let bytes = serde_json::to_vec(&rows).unwrap();
        let path = secrets.path().join("people");
        std::fs::write(&path, &bytes).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let directory: Directory = serde_json::from_value(json!({
            "entriesRef":"secret:file/people",
            "entriesDigest":registry_platform_config::sha256_uri(&bytes)
        }))
        .unwrap();
        directory.check(&resolver, "submit", selector, None, true)
    };
    let known = row(Some("https://people.example"));
    check(json!([known]), "lawyer").unwrap();
    let mut second = row(None);
    second["application"] = json!("XYZ");
    assert!(matches!(
        check(json!([known, second]), "lawyer"),
        Err(Error::Incompatible)
    ));
    // Another selector's row does not have to say it.
    second["selector"] = json!("office");
    check(json!([known, second]), "lawyer").unwrap();
}

/// The applicant comes from the sign-in, so a list beside it would name other
/// people. Everybody else stands in the list.
#[test]
fn the_variant_of_an_access_fits_the_reader_that_the_step_names() {
    let given = |field: &str| {
        json!({"group":"kept","field":field,"provider":"documents.archive","operation":"keep",
            "settings":{"policy":"permits","custodian":"archive"}})
    };
    let case = json!({"group":"request","field":"application","start":true,
        "trigger":{"provider":"service.desk","request":"submit","version":"1"}});
    let field = json!({"type":"reference","basis":"confirmed"});
    let step = |selector: &str| {
        let provider = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
            "kind":"FlowProvider","provider":"documents.archive","version":"1",
            "operations":{"open":[{"activity":"grant-document-access",
                "settings":{"policy":"permits","selector":selector,"expiryHours":"720","granteeKind":"human"},
                "recipient":"archive","purpose":"open-permit",
                "inputs":{"application":field,"document":field,"version":field},
                "origins":{"application":case,"document":given("document"),"version":given("version")}}]}});
        let bytes = serde_json::to_vec(&provider).unwrap();
        let digest = registry_platform_config::sha256_uri(&bytes);
        crate::installation::decode_export(&bytes, "documents.archive", &digest)
            .unwrap()
            .operations["open"][0]
            .clone()
    };
    let applicant = json!({"type":"grant","custodian":"office","documentRole":"kept",
        "policy":{"id":"permits","version":"1","digest":pin()}});
    let mut listed = applicant.clone();
    listed["directory"] = json!({"entriesRef":"secret:file/people","entriesDigest":pin()});
    let mut unlinked = applicant.clone();
    unlinked.as_object_mut().unwrap().remove("documentRole");
    for (selector, variant, problem) in [
        ("initiator", &applicant, None),
        ("initiator", &listed, Some("Remove directory")),
        ("initiator", &unlinked, Some("Write in documentRole")),
        ("lawyer", &listed, None),
        ("lawyer", &applicant, Some("Add directory")),
    ] {
        let config: Config = serde_json::from_value(variant.clone()).unwrap();
        let op = step(selector);
        assert_eq!(
            check_operation(&config, &op).is_ok(),
            problem.is_none(),
            "{selector} {variant}"
        );
        let fix = config.reader_problem(&op).map(|(_, fix)| fix);
        assert_eq!(fix.is_some(), problem.is_some());
        assert!(fix
            .unwrap_or_default()
            .contains(problem.unwrap_or_default()));
    }
}

/// Neither the service that filed nor the owner of an event stands in for the
/// person who applied.
#[test]
fn a_run_without_a_person_gives_the_applicant_no_access() {
    let run = |protected: Value| Invocation {
        run: uuid::Uuid::new_v4(),
        step: "allow".into(),
        operation: "archive.open".into(),
        operation_key: pin(),
        destination: "archive".into(),
        audience: "urn:archive".into(),
        service_role: "worker".into(),
        binding_revision: pin(),
        call: json!({"values":{}}),
        protected,
        deadline_seconds: None,
    };
    let portal = json!({"issuer":"https://services.example","subject":"portal"});
    let person = json!({"issuer":"https://people.example","signInIssuer":"https://id.example","subject":"mara"});
    let reader = dispatch::applicant(&run(json!({"caller":portal,"person":person}))).unwrap();
    assert_eq!(
        (
            reader.issuer.as_ref().unwrap().as_str(),
            reader.subject.as_str()
        ),
        ("https://people.example", "mara")
    );
    assert_eq!(
        reader.sign_in_issuer.unwrap().as_str(),
        "https://id.example"
    );
    for key in ["issuer", "signInIssuer"] {
        let mut incomplete = person.clone();
        incomplete.as_object_mut().unwrap().remove(key);
        assert!(dispatch::applicant(&run(json!({"caller":portal,"person":incomplete}))).is_err());
    }
    for nobody in [
        json!({"caller":portal}),
        json!({"producer":{"source":"licences","objectType":"case"}}),
    ] {
        assert!(matches!(
            dispatch::applicant(&run(nobody)),
            Err(Error::Denied)
        ));
    }
    let unsigned = json!({"caller":portal,"person":{"subject":"mara"}});
    assert!(dispatch::applicant(&run(unsigned)).is_err());
}

fn addressed(to: &str, field: Value, origins: Value) -> bool {
    let (step, op) = tell(to, field, origins);
    install::fixed_recipient(&step, &op)
}

/// The step of a message whose address the author mapped as given. A script of
/// the same flow always returns one address.
fn tell(to: &str, field: Value, origins: Value) -> (registry_flow_core::Step, Operation) {
    let person = json!({"type":"string","maximumLength":254,"basis":"confirmed"});
    let form = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"service.notice","version":"1",
        "requests":{"submit":{"version":"1","fields":{"to":person}}}});
    let mail = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"notifications.email","version":"1",
        "operations":{"send":[{"activity":"send-message","recipient":"mail-service",
            "purpose":"send-email",
            "settings":{"sender":"office","template":"ready","version":"1","locale":"en"},
            "inputs":{"to":field},"origins":origins}]}});
    let process = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" expressionLanguage="urn:registry:flow:condition:1" targetNamespace="urn:example:notice"><process id="service" isExecutable="true">
<startEvent id="start"><extensionElements><flow:request ref="form.submit"/></extensionElements></startEvent>
<scriptTask id="choose" scriptFormat="rhai"><extensionElements><flow:script ref="address"><flow:input name="given" from="start.to"/></flow:script></extensionElements></scriptTask>
<serviceTask id="tell"><extensionElements><flow:call ref="mail.send" sender="office" template="ready" version="1" locale="en"><flow:input name="to" {to}/></flow:call></extensionElements></serviceTask>
<exclusiveGateway id="report"/>
<endEvent id="done"/><endEvent id="nobody"/>
<sequenceFlow id="a" sourceRef="start" targetRef="choose"/>
<sequenceFlow id="b" sourceRef="choose" targetRef="tell"/>
<sequenceFlow id="c" sourceRef="tell" targetRef="report"/>
<sequenceFlow id="sent" sourceRef="report" targetRef="done">
  <conditionExpression xsi:type="tFormalExpression">tell.status = "accepted"</conditionExpression>
</sequenceFlow>
<sequenceFlow id="unsent" sourceRef="report" targetRef="nobody">
  <conditionExpression xsi:type="tFormalExpression">tell.status = "no-recipient"</conditionExpression>
</sequenceFlow></process></definitions>"#
    );
    let flow = r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: notice, version: "1"}
connections: {form: service.notice, mail: notifications.email}
processes:
  service:
    file: processes/service.bpmn
    callers: {machine: {roles: [intake]}}
    asService: {role: worker, products: [mail]}
scripts:
  address:
    runtime: rhai
    file: scripts/address.rhai
    inputs: {given: {type: string, maximumLength: 254, basis: confirmed}}
    outputs: {to: {type: string, maximumLength: 254}}
"#;
    let script = r#"fn transform(input) { #{to: "office@example.test"} }"#;
    let files = [
        ("flow.yaml", flow.as_bytes().to_vec()),
        ("processes/service.bpmn", process.into_bytes()),
        ("scripts/address.rhai", script.as_bytes().to_vec()),
        (
            "contracts/providers/service.notice.json",
            serde_json::to_vec(&form).unwrap(),
        ),
        (
            "contracts/providers/notifications.email.json",
            serde_json::to_vec(&mail).unwrap(),
        ),
    ];
    let files = files.map(|(name, bytes)| (name.to_owned(), bytes));
    let plan = match registry_flow_core::load_sources(files.into_iter().collect()) {
        Ok(project) => project.plan,
        Err(problems) => panic!("{to}: {problems:?}"),
    };
    let step = &plan.processes["service"].steps["tell"];
    (step.clone(), plan.operation(step).unwrap().clone())
}

#[test]
fn only_an_address_that_stands_in_the_installed_step_is_fixed() {
    let constant = json!({"type":"string","maximumLength":254,"constant":true});
    for to in ["office@example.test", "+15555550100", "licensing-office"] {
        let written = format!(r#"value="{to}""#);
        assert!(addressed(&written, constant.clone(), json!({})), "{to}");
    }
    let value = |basis: &str| json!({"type":"string","maximumLength":254,"basis":basis});
    let from_the_form = json!({"to":{"group":"request","field":"to","start":true,
        "trigger":{"provider":"service.notice","request":"submit","version":"1"}}});
    assert!(!addressed(
        r#"from="start.to""#,
        value("confirmed"),
        from_the_form
    ));
    // The script returns the address of the office for every run.
    assert!(!addressed(
        r#"from="choose.to""#,
        value("derived"),
        json!({})
    ));
}

#[test]
fn delivery_installs_payload_cleanup_after_the_journal() {
    let ids: Vec<_> = super::migrations()
        .iter()
        .map(|migration| migration.id)
        .collect();
    assert_eq!(
        ids,
        [
            "handoff-v1",
            "handoff-retention-v1",
            "handoff-upload-v1",
            "handoff-terminal-v1",
            "handoff-spent-v1"
        ]
    );
}
