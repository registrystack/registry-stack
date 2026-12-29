// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_casework_client::{ReviewPolicy, ReviewPolicyClosure};
use registry_platform_httputil::client::StaticToken;
use std::io::{BufRead, BufReader, Write};

fn fire_policy(change: impl FnOnce(&mut Value)) -> ReviewPolicyClosure {
    let mut project = registry_platform_yaml::Reader::new("casework.yaml")
        .scan(include_bytes!(
            "../../../../products/casework/examples/municipal-review/casework.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let policy = &mut project["reviewPolicies"]["fire_safety"];
    change(policy);
    let mut definition = policy.clone();
    definition["id"] = json!("fire_safety");
    let policy: ReviewPolicy = serde_json::from_value(definition).unwrap();
    policy
        .compile(&serde_json::from_value(project).unwrap())
        .unwrap()
}

#[tokio::test]
async fn the_pinned_answer_must_fit_before_an_office_task_is_permitted() {
    for (deadline, maximum, expected) in [
        (Some(259200), 10_000, true),
        (Some(259200), 10_001, false),
        (None, 10_001, false),
        (None, 9_999, true),
    ] {
        let policy = fire_policy(|p| {
            p["resultSchema"]["properties"]["capacity"]["maximum"] = json!(maximum);
        });
        assert_admission(answer_pin("fire_safety"), policy, deadline, expected).await;
    }
}

async fn assert_admission(
    mut pin: AnswerPin,
    policy: ReviewPolicyClosure,
    deadline: Option<i64>,
    expected: bool,
) {
    pin.policy = policy.binding();
    pin.token = Arc::new(StaticToken::new("fixture").unwrap());
    let (mut owner, mut request) = with_fire_pin(pin);
    request.deadline_seconds = deadline;

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = format!("http://{}/", listener.local_addr().unwrap());
    owner.office = CaseworkClient::new(CaseworkClientConfig::new(
        endpoint.parse().unwrap(),
        PeerPolicy::AcceptDevelopmentPeer,
    ))
    .unwrap();
    let reads = if expected { 1 } else { 2 };
    let (sent, observed) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let response = serde_json::to_string(&policy).unwrap();
        for connection in listener.incoming().take(reads) {
            let mut peer = connection.unwrap();
            let mut lines = BufReader::new(&peer).lines().map(|line| line.unwrap());
            assert_eq!(
                lines.next().unwrap(),
                "GET /v1/review-policies/fire_safety?accessProfile=producer HTTP/1.1"
            );
            assert!(lines.any(|line| line.is_empty()));
            sent.send(()).unwrap();
            write!(
                peer,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\
                     Traceparent: 00-0123456789abcdef0123456789abcdef-0123456789abcdef-01\r\n\
                     Registry-Review-Expiry: registry.review.expiry.v1\r\n\
                     Content-Length: {}\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
        }
    });
    assert_eq!(owner.permits(&request).await, expected);
    if !expected {
        assert!(matches!(
            owner.observe(&request, Mode::Dispatch, None).await,
            Observation::Denied
        ));
    }
    assert_eq!(observed.try_iter().count(), reads);
    server.join().unwrap();
}

#[tokio::test]
async fn answer_status_must_cover_the_offered_outcomes() {
    let pin = pin_with_outputs("fire_safety", |out| {
        out["status"]["codes"] = json!(["answered", "superseded"]);
    });
    let policy = fire_policy(|_| {});
    assert_eq!(pin.check_result(&policy), Err(Error::Denied));
    let found_only = fire_policy(|p| p["stages"][0]["outcomes"] = json!(["found"]));
    assert!(pin.check_result(&found_only).is_ok());
    let complete = pin_with_outputs("fire_safety", |out| {
        out["status"]["codes"] = json!(["answered", "unable", "superseded"]);
    });
    assert!(complete.check_result(&policy).is_ok());
    assert_admission(pin, policy, Some(259200), false).await;
}

#[tokio::test]
async fn answer_status_refuses_an_unmapped_outcome() {
    let policy = fire_policy(|p| {
        p["outcomes"]["visit"] = json!({
            "label":"Arrange a visit","settlement":"answered",
            "reasonRequired":false,"publicReason":"none"
        });
    });
    assert_admission(answer_pin("fire_safety"), policy, None, false).await;
}

#[tokio::test]
async fn answer_status_refuses_a_required_result_for_unable() {
    let policy = fire_policy(|p| p["outcomes"]["unable"]["resultRequired"] = json!(true));
    assert_admission(answer_pin("fire_safety"), policy, None, false).await;
}

#[tokio::test]
async fn an_answer_cannot_require_a_public_reason_without_a_projection() {
    for outcome in ["found", "unable"] {
        let policy = fire_policy(|p| p["outcomes"][outcome]["publicReason"] = json!("required"));
        let pin = answer_pin("fire_safety");
        assert_eq!(pin.check_result(&policy), Err(Error::Denied));
        assert_admission(pin, policy, Some(259200), false).await;
    }
}

#[test]
fn every_possible_value_must_fit_the_selected_answer() {
    let pin = answer_pin("fire_safety");
    for (name, property, fits) in [
        (
            "capacity",
            json!({"type":"integer","minimum":-1,"maximum":90}),
            false,
        ),
        ("capacity", json!({"type":"integer","minimum":0}), false),
        (
            "access",
            json!({"type":"string","enum":["clear","unknown"]}),
            false,
        ),
        ("access", json!({"type":"string","enum":["blocked"]}), true),
        (
            "conditions",
            json!({"type":"string","maxLength":201}),
            false,
        ),
        ("conditions", json!({"type":"string","maxLength":150}), true),
        ("conditions", json!({"type":"string"}), false),
    ] {
        let policy = fire_policy(|p| p["resultSchema"]["properties"][name] = property);
        assert_eq!(pin.check_result(&policy).is_ok(), fits, "{name}");
    }
}

#[test]
fn the_same_policy_can_fit_one_checked_output_but_exceed_another() {
    let policy = fire_policy(|_| {});
    let narrower = pin_with_outputs("fire_safety", |out| {
        out["capacity"]["maximum"] = json!(9_999);
    });
    assert!(answer_pin("fire_safety").check_result(&policy).is_ok());
    assert_eq!(narrower.check_result(&policy), Err(Error::Denied));
}

#[test]
fn found_requires_the_exact_projection_even_if_flow_allows_an_omission() {
    let pin = pin_with_outputs("fire_safety", |out| {
        out["conditions"]["optional"] = json!(true)
    });
    assert!(pin.check_result(&fire_policy(|_| {})).is_ok());
    for policy in [
        fire_policy(|p| p["outcomes"]["found"]["resultRequired"] = json!(false)),
        fire_policy(|p| {
            p["outcomes"]["found"]["resultRequired"] = json!(false);
            p.as_object_mut().unwrap().remove("resultSchema");
        }),
        fire_policy(|p| p["resultSchema"]["required"] = json!(["capacity", "access"])),
        fire_policy(|p| p["resultSchema"]["properties"]["extra"] = json!({"type":"string"})),
        fire_policy(|p| p["resultSchema"]["patternProperties"] = json!({"^x": {"type":"string"}})),
    ] {
        assert_eq!(pin.check_result(&policy), Err(Error::Denied));
    }
}

#[test]
fn each_offered_answer_needs_a_matching_projection() {
    let pin = answer_pin("fire_safety");
    for policy in [
        fire_policy(|p| {
            let mut third = p["outcomes"]["unable"].clone();
            third["label"] = json!("Needs a site visit");
            p["outcomes"]["visit"] = third;
        }),
        fire_policy(|p| p["outcomes"]["unable"]["resultRequired"] = json!(true)),
    ] {
        assert_eq!(pin.check_result(&policy), Err(Error::Denied));
    }
}

#[test]
fn a_fractional_number_cannot_supply_an_integer_or_a_fixed_scale_string() {
    let policy =
        fire_policy(|p| p["resultSchema"]["properties"]["capacity"]["type"] = json!("number"));
    // Both endpoints are whole, but Casework also admits a choice between them.
    let choice = serde_json::from_str(r#"{"capacity":{"enum":[0.5]}}"#).unwrap();
    policy.validate_result_constraints(&choice).unwrap();
    let pin = pin_with_outputs("fire_safety", |out| {
        out["capacity"] = json!({"type":"decimal","scale":2,"basis":"confirmed","on":["answered"]});
    });
    assert_eq!(
        answer_pin("fire_safety").check_result(&policy),
        Err(Error::Denied)
    );
    assert_eq!(pin.check_result(&policy), Err(Error::Denied));
    for (property, fits) in [
        (json!({"type":"string","enum":["1.20","2.3"]}), false),
        (json!({"type":"string","enum":["1.20","2.30"]}), true),
    ] {
        let policy = fire_policy(|p| p["resultSchema"]["properties"]["capacity"] = property);
        assert_eq!(pin.check_result(&policy).is_ok(), fits);
    }
}

#[test]
fn text_must_fit_both_the_character_and_byte_limits() {
    let pin = pin_with_outputs("fire_safety", |out| {
        out["conditions"]["allowEmpty"] = json!(false);
        out["conditions"]["maximumUtf8Bytes"] = json!(8);
    });
    for (property, fits) in [
        (json!({"type":"string","maxLength":2}), false),
        (json!({"type":"string","minLength":1,"maxLength":2}), true),
        (json!({"type":"string","minLength":1,"maxLength":3}), false),
    ] {
        let policy = fire_policy(|p| p["resultSchema"]["properties"]["conditions"] = property);
        assert_eq!(pin.check_result(&policy).is_ok(), fits);
    }
    let nonblank = pin_with_outputs("fire_safety", |out| {
        out["conditions"]["allowEmpty"] = json!(false);
        out["conditions"]["nonblankWithoutControls"] = json!(true);
    });
    let policy =
        fire_policy(|p| p["resultSchema"]["properties"]["conditions"]["minLength"] = json!(1));
    assert_eq!(nonblank.check_result(&policy), Err(Error::Denied));
}

#[test]
fn dense_capacity_cannot_feed_a_stepped_answer_with_matching_endpoints() {
    let policy = fire_policy(|p| {
        p["resultSchema"]["properties"]["capacity"] =
            json!({"type":"integer","minimum":0,"maximum":10_000});
    });
    let stepped = pin_with_outputs("fire_safety", |out| out["capacity"]["step"] = json!(2));
    assert_eq!(stepped.check_result(&policy), Err(Error::Denied));
}
