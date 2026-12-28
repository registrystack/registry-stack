// SPDX-License-Identifier: Apache-2.0

use registry_flow_delivery::{
    notification::{Connection, Notification, Operation, Protection},
    Effect, Failure,
};
use serde_json::json;

fn effect() -> Effect<'static> {
    Effect {
        institution: "city",
        run: "r1",
        element: "notify",
        operation: "notify",
        destination: "partner.local_office",
    }
}

fn install(port: u16) -> Connection {
    Connection::install(
        format!("http://127.0.0.1:{port}").parse().unwrap(),
        effect().destination,
        [Operation::new("notify", 1, Protection::UniqueEvent).unwrap()],
    )
    .unwrap()
}

#[test]
fn the_only_business_fields_are_opaque_event_and_record_references() {
    let n = Notification::new("evt-1", "record-1").unwrap();
    assert_eq!(
        serde_json::to_value(&n).unwrap(),
        json!({"eventRef":"evt-1","record":"record-1"})
    );
    assert!(Notification::new("evt-1", "12 Market Square").is_err());
    assert!(serde_json::from_value::<Notification>(json!({
        "eventRef":"evt-1","record":"record-1","street":"12 Market Square"
    }))
    .is_err());
}

#[test]
fn keys_bind_scope_and_action_but_do_not_change_on_payload_substitution() {
    let scope = effect();
    let key = scope.key("reserve").unwrap();
    assert_eq!(scope.key("reserve").unwrap(), key);
    assert_ne!(scope.key("upload").unwrap(), key);
    for changed in [
        Effect {
            institution: "elsewhere",
            ..scope
        },
        Effect { run: "r2", ..scope },
        Effect {
            element: "other",
            ..scope
        },
        Effect {
            operation: "other",
            ..scope
        },
        Effect {
            destination: "elsewhere",
            ..scope
        },
    ] {
        assert_ne!(changed.key("reserve").unwrap(), key);
    }
    let connection = install(4500);
    let bind = |record| {
        connection
            .prepare(scope, 1, Notification::new("evt-1", record).unwrap())
            .unwrap()
    };
    assert_eq!(bind("a").key(), bind("b").key());
    assert_ne!(bind("a").digest(), bind("b").digest());
    assert_eq!(install(4501).validate(&bind("a")), Err(Failure::Binding));
    assert!(connection
        .prepare(scope, 2, Notification::new("evt-1", "r1").unwrap())
        .is_err());
}

#[test]
fn reject_ambiguous_connections_and_nonlocal_synthetic_targets() {
    let op = Operation::new("notify", 1, Protection::LookupOnly).unwrap();
    assert!(Connection::install(
        "http://127.0.0.1".parse().unwrap(),
        "partner",
        [op.clone(), op.clone()]
    )
    .is_err());
    assert!(Connection::install("http://example.test/".parse().unwrap(), "partner", [op]).is_err());
}

#[test]
fn operation_key_belongs_to_the_worker_and_is_one_safe_path_segment() {
    let owner = install(4500);
    let bind = |key| {
        owner.prepare_key(
            effect().destination,
            "notify",
            1,
            key,
            Notification::new("e", "r").unwrap(),
        )
    };
    assert_eq!(bind("sha256:123").unwrap().key(), "sha256:123");
    for key in ["", ".", "..", "a/b", "a?b", "a#b", &"x".repeat(161)] {
        assert!(bind(key).is_err());
    }
    assert!(Notification::new(&"e".repeat(161), "r").is_err());
}

#[test]
fn checked_call_must_match_the_installed_operation_and_only_its_two_fields() {
    let owner = install(4500);
    let bind = |call| {
        owner.prepare_call(
            effect().destination,
            "send",
            "receiver.notify",
            1,
            "key",
            &call,
        )
    };
    let call =
        json!({"step":"send","operation":"receiver.notify","values":{"eventRef":"e","record":"r"}});
    let valid = bind(call.clone()).unwrap();
    assert_eq!(valid.key(), "key");
    for (field, wrong) in [
        ("step", json!("different")),
        ("operation", json!("partner.notify")),
        ("url", json!("other")),
        (
            "values",
            json!({"eventRef":"e","record":"r","address":"restricted"}),
        ),
    ] {
        let mut bad = call.clone();
        bad[field] = wrong;
        assert!(bind(bad).is_err());
    }
    assert!(matches!(owner.prepare_call(effect().destination,"send","receiver.remind",1,"key",
        &json!({"step":"send","operation":"receiver.remind","values":{"eventRef":"e","record":"r"}})),Err(Failure::Unavailable)));
}

#[test]
fn empty_settings_pin_the_installed_numeric_version_and_keep_two_fields() {
    let owner = Connection::install(
        "http://127.0.0.1:4500".parse().unwrap(),
        effect().destination,
        [Operation::new("inform", 17, Protection::LookupOnly).unwrap()],
    )
    .unwrap();
    let bind = |version, settings| {
        owner.prepare_call(
        effect().destination, "inform_target", "partner.inform", version, "key",
        &json!({"step":"inform_target","operation":"partner.inform","values":{"eventRef":"e","record":"r"},"settings":settings}),
    )
    };
    assert!(bind(17, json!({})).is_ok());
    assert!(bind(1, json!({})).is_err());
    for bad in [json!({"template":"late"}), json!([]), json!(null)] {
        assert!(bind(17, bad).is_err());
    }
}
