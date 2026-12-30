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
    assert!(directory.current.is_some());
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
            Some(Config::Grant { directory, .. }) => directory.current.is_some(),
            _ => panic!("every step of this installation gives access"),
        })
        .collect();
    // Only the step with the same reviewed settings reads the active list.
    assert_eq!(lists, [true, false]);
}
