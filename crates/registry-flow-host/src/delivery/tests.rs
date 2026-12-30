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

/// Every access names where its reader signs in. The two formats differ only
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
    let person = json!({"issuer":"https://people.example","subject":"mara"});
    let (issuer, subject) =
        dispatch::applicant(&run(json!({"caller":portal,"person":person}))).unwrap();
    assert_eq!(
        (issuer.as_str(), subject.as_str()),
        ("https://people.example", "mara")
    );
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
