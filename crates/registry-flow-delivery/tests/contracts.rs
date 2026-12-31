// SPDX-License-Identifier: Apache-2.0

use registry_flow_delivery::Effect;

fn effect() -> Effect<'static> {
    Effect {
        institution: "city",
        run: "r1",
        element: "notify",
        operation: "notify",
        destination: "partner.local_office",
    }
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
}
