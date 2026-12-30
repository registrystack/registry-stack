// SPDX-License-Identifier: Apache-2.0
use super::*;

fn pin() -> Config {
    serde_json::from_value(json!({"service":"fees", "handler":"estimate",
        "bundleDigest": format!("sha256:{}", "a".repeat(64))}))
    .unwrap()
}

fn operation() -> Operation {
    serde_json::from_value(json!({
        "activity":"call-external", "recipient":"fees", "purpose":"estimate", "function":pin(),
        "settings":{"version":"1"}, "origins":{},
        "inputs":{"cents":{"type":"integer","minimum":0,"maximum":10000,"basis":"confirmed"}},
        "outputs":{"status":{"type":"code","codes":["ready"],"basis":"derived"},
            "charge":{"type":"integer","minimum":0,"maximum":10000,"basis":"derived"}},
        "recovery":{"method":"read","protection":"none","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":30,"evidenceSeconds":3600}
    }))
    .unwrap()
}

#[test]
fn operator_and_export_must_name_the_same_full_revision_and_handler() {
    let op = operation();
    assert!(accepts(&pin(), &op));
    for (field, value) in [
        ("handler", "other".to_string()),
        ("service", "other".to_string()),
        ("bundleDigest", format!("sha256:{}b", "a".repeat(63))),
    ] {
        let mut changed = json!(pin());
        changed[field] = value.into();
        let other = serde_json::from_value(changed).unwrap();
        assert!(!accepts(&other, &op));
    }
    let mut op = op;
    op.function = None;
    assert!(!accepts(&pin(), &op));
}

#[test]
fn no_endpoint_tail_or_credentials_off_the_approved_transport() {
    let url = |origin: &str| gateway(origin.parse().unwrap(), &pin());
    assert_eq!(
        url("http://127.0.0.1:8120").unwrap().as_str(),
        "http://127.0.0.1:8120/api/machine/functions/estimate"
    );
    for invalid in [
        "http://127.0.0.1:8120/latest",
        "http://127.0.0.1:8120/?x=y",
        "http://127.0.0.1:8120/#preview",
        "http://fees.example.test",
    ] {
        assert!(url(invalid).is_err());
    }
}

#[test]
fn closed_fields_do_not_disclose_authority_or_accept_a_surplus_reply() {
    let op = operation();
    assert!(closed(&op.inputs, &json!({"cents":0})));
    for bad in [
        json!({"cents":-1}),
        json!({"cents":10001}),
        json!({"cents":null}),
        json!({"cents":1,"actor":"extra"}),
        json!({"cents":"99"}),
    ] {
        assert!(!closed(&op.inputs, &bad));
    }
    assert!(answer(&op.outputs, br#"{"status":"ready","charge":10000}"#).is_ok());
    for bad in [
        r#"{"status":"ready","charge":10001}"#,
        r#"{"status":"ready","charge":1,"charge":2}"#,
        r#"{"status":"ready","charge":1,"subject":"extra"}"#,
        r#"{"status":"other","charge":1}"#,
        r#"{"status":"ready"}"#,
    ] {
        assert!(answer(&op.outputs, bad.as_bytes()).is_err());
    }
}

struct Issuer(Option<http::client::TokenError>);

#[async_trait::async_trait]
impl TokenProvider for Issuer {
    async fn bearer_token(
        &self,
    ) -> std::result::Result<http::client::BearerToken, http::client::TokenError> {
        match self.0 {
            Some(missing) => Err(missing),
            None => http::client::BearerToken::new("synthetic-token"),
        }
    }
}

pub(crate) async fn call(port: u16, missing: Option<http::client::TokenError>) -> Observation {
    let function = Function {
        target: gateway(format!("http://127.0.0.1:{port}").parse().unwrap(), &pin()).unwrap(),
        process: "quote".into(),
        step: "price".into(),
        operation: "fees.estimate".into(),
        export: operation(),
        binding: Binding {
            destination: "functions.fees".into(),
            audience: "urn:registry:service:fees:functions".into(),
            role: "worker".into(),
            kind: Kind::Read,
            owner_expiry: false,
            maximum_attempts: 1,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 2000,
            recovery_seconds: 30,
            receipt_seconds: 3600,
            business_uniqueness: false,
        },
        token: Arc::new(Issuer(missing)),
        peer: PeerPolicy::RefuseDevelopmentPeer,
    };
    let request = Invocation {
        run: uuid::Uuid::new_v4(),
        step: "price".into(),
        operation: "fees.estimate".into(),
        operation_key: format!("sha256:{}", "b".repeat(64)),
        destination: "functions.fees".into(),
        audience: "urn:registry:service:fees:functions".into(),
        service_role: "worker".into(),
        binding_revision: "checked".into(),
        call: json!({"step":"price","operation":"fees.estimate","version":"1",
            "values":{"cents":5}}),
        protected: json!({"process":"quote","procedure":"quote"}),
        deadline_seconds: None,
    };
    function.observe(&request, Mode::Dispatch, None).await
}

#[tokio::test]
async fn a_gateway_that_is_away_costs_no_attempt() {
    use http::client::TokenError;
    // Nothing listens on this port once the listener is gone.
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = gone.local_addr().unwrap().port();
    drop(gone);
    assert!(matches!(call(port, None).await, Observation::NotDispatched));
    for status in [401, 429, 502, 503, 504] {
        let away = Some(TokenError::Protocol { status });
        assert!(matches!(call(port, away).await, Observation::NotDispatched));
    }
    let refused = Some(TokenError::Refused {
        code: http::client::OAuthErrorCode::InvalidClient,
    });
    assert!(matches!(call(port, refused).await, Observation::Denied));
}

#[tokio::test]
async fn a_gateway_that_took_the_call_and_went_away_spends_the_attempt() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let gateway = std::thread::spawn(move || {
        let (mut taken, _) = listener.accept().unwrap();
        let mut head = [0; 64];
        std::io::Read::read(&mut taken, &mut head).unwrap()
    });
    assert!(matches!(call(port, None).await, Observation::Unknown));
    assert!(gateway.join().unwrap() > 0);
}
