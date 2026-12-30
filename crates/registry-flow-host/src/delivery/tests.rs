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
    for other in [
        "",
        " ",
        "licensing-office",
        "0555 550 100",
        "one@example.test,two@example.test",
        "one@example.test two@example.test",
        "person@example.test\r\nBcc: other@example.test",
    ] {
        assert!(address(other).is_none(), "{other:?}");
    }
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
