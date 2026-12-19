// SPDX-License-Identifier: Apache-2.0
use registry_payment_protocol::{CollectionState, Money};
use registry_payment_simulator_connector::{ProviderCommand, SimulatorConnection};

fn connection() -> SimulatorConnection {
    SimulatorConnection {
        base_url: "http://127.0.0.1:8099/".into(),
        tenant: "pilot".into(),
        biller: "ministry".into(),
        biller_name: "Ministry".into(),
        callback_url: "https://programme.example.test/callback".into(),
        return_url: None,
        payer_fi_bic: "SIMBANK".into(),
    }
}
fn command() -> ProviderCommand {
    ProviderCommand {
        request_id: "request1".into(),
        rtp_id: 1,
        bill_id: "bill1".into(),
        payer_address: "synthetic-payer".into(),
        money: Money {
            value: "25.50".into(),
            currency: "USD".into(),
            scale: 2,
        },
    }
}
#[test]
fn synthetic_transport_cannot_point_to_live_or_named_remote_hosts() {
    assert!(connection().validate().is_ok());
    for base in [
        "https://bank.example/",
        "http://192.168.1.1/",
        "http://user@127.0.0.1/",
        "http://127.0.0.1/?token=secret",
        " http://127.0.0.1/",
        "http://127.0.0.1/\n",
        "http://127.0.0.1/\\",
    ] {
        let mut config = connection();
        config.base_url = base.into();
        assert!(config.validate().is_err());
    }
}
#[test]
fn the_synthetic_transport_takes_loopback_address_literals_and_no_name() {
    for base in ["http://127.0.0.1/", "http://[::1]/"] {
        let mut config = connection();
        config.base_url = base.into();
        assert!(config.validate().is_ok(), "{base}");
    }
    for base in [
        "http://localhost/",
        "http://10.0.0.1/",
        "http://a.localhost/",
    ] {
        let mut config = connection();
        config.base_url = base.into();
        assert!(config.validate().is_err(), "{base}");
    }
}
#[test]
fn request_amount_is_an_exact_json_number_even_near_the_portable_bound() {
    let mut cmd = command();
    cmd.money.value = "90071992547409.91".into();
    let body = String::from_utf8(cmd.encode(&connection()).unwrap()).unwrap();
    assert!(body.contains("\"amount\":90071992547409.91"));
    assert!(!body.contains("\"amount\":\""));
}
#[test]
fn com_pending_does_not_confirm_and_mismatched_facts_are_refused() {
    let body = br#"{"transferRequestId":"tr1","RequestId":"request1","rtpId":1,"billId":"bill1","amount":25.50,"currency":"USD","requestStatus":"COM","paymentStatus":"PENDING","lastUpdateDate":1}"#;
    let cmd = command();
    let observation = cmd.decode_status("tr1", body).unwrap();
    assert_eq!(observation.state, CollectionState::Pending);
    for (from, to) in [
        ("25.50", "25.51"),
        ("USD", "EUR"),
        ("bill1", "bill2"),
        ("request1", "request2"),
        ("\"rtpId\":1", "\"rtpId\":2"),
    ] {
        let changed = String::from_utf8(body.to_vec()).unwrap().replace(from, to);
        assert!(cmd.decode_status("tr1", changed.as_bytes()).is_err());
    }
    assert!(cmd.decode_status("wrong-transfer", body).is_err());
}
#[test]
fn confirmation_requires_synthetic_reference_and_exact_valid_pair() {
    let body = br#"{"transferRequestId":"tr1","RequestId":"request1","rtpId":1,"billId":"bill1","amount":25.5,"currency":"USD","requestStatus":"COM","paymentStatus":"PAID","lastUpdateDate":1,"PaymentReferenceID":"SIM-1"}"#;
    assert_eq!(
        command().decode_status("tr1", body).unwrap().state,
        CollectionState::Confirmed
    );
    for (from, to) in [("SIM-1", "BANK-1"), ("COM", "PND"), ("25.5", "25.50001")] {
        let changed = String::from_utf8(body.to_vec()).unwrap().replace(from, to);
        assert!(command().decode_status("tr1", changed.as_bytes()).is_err());
    }
}

// Captured from the payment simulator for a payer whose outcome rule is
// `cancelled`: the rule settles the request at creation.
const CANCELLED_TRANSFER: &str = "97b18987-d833-413d-80cb-ce8f83e5468d";
const CANCELLED_ACCEPTANCE: &str = r#"{"responseCode":"00","responseDescription":"Accepted","requestID":"request1","rtpId":1,"transferRequestId":"97b18987-d833-413d-80cb-ce8f83e5468d"}"#;
const CANCELLED_STATUS: &str = r#"{"transferRequestId":"97b18987-d833-413d-80cb-ce8f83e5468d","RequestId":"request1","rtpId":1,"billId":"bill1","amount":25.50,"currency":"USD","requestStatus":"RJC","paymentStatus":"FAILED","lastUpdateDate":1795128182,"failureReason":"payer-cancelled"}"#;

#[test]
fn payer_cancellation_is_a_failed_collection() {
    let observation = command()
        .decode_status(CANCELLED_TRANSFER, CANCELLED_STATUS.as_bytes())
        .unwrap();
    assert_eq!(observation.state, CollectionState::Failed);
    assert_eq!(
        observation.failure_reason.as_deref(),
        Some("payer-cancelled")
    );
    assert_eq!(observation.provider_reference, None);
    for (from, to) in [
        ("payer-cancelled", "payer-unsure"),
        ("\"RJC\"", "\"EXP\""),
        (
            "\"failureReason\"",
            "\"PaymentReferenceID\":\"SIM-1\",\"failureReason\"",
        ),
    ] {
        let changed = CANCELLED_STATUS.replace(from, to);
        assert!(command()
            .decode_status(CANCELLED_TRANSFER, changed.as_bytes())
            .is_err());
    }
}

#[tokio::test]
async fn a_cancelled_payer_rule_reaches_the_connector_as_a_failed_collection() {
    use registry_payment_simulator_connector::SimulatorClient;
    use registry_platform_httputil::client::BearerToken;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for (route, body) in [
            ("POST /rtpRequest ".to_owned(), CANCELLED_ACCEPTANCE),
            (
                format!("GET /transferRequests/{CANCELLED_TRANSFER} "),
                CANCELLED_STATUS,
            ),
        ] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let count = socket.read(&mut request).await.unwrap();
            assert!(std::str::from_utf8(&request[..count])
                .unwrap()
                .starts_with(&route));
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Payment-Simulator: synthetic\r\nX-CorrelationID: request1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });
    let mut config = connection();
    config.base_url = format!("http://{address}/");
    let client = SimulatorClient::new(config).unwrap();
    let token = BearerToken::new("canary-synthetic-provider-token").unwrap();
    let transfer = client.submit(&command(), &token).await.unwrap();
    assert_eq!(transfer, CANCELLED_TRANSFER);
    let observation = client.observe(&command(), &transfer, &token).await.unwrap();
    assert_eq!(observation.state, CollectionState::Failed);
    assert_eq!(
        observation.failure_reason.as_deref(),
        Some("payer-cancelled")
    );
    server.await.unwrap();
}

#[tokio::test]
async fn an_invalid_acknowledgement_after_dispatch_is_an_unknown_outcome() {
    use registry_payment_simulator_connector::{ConnectorError, SimulatorClient};
    use registry_platform_httputil::client::BearerToken;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for body in [
        "not-json",
        r#"{"responseCode":"00","responseDescription":"Accepted","requestID":"wrong","rtpId":1,"transferRequestId":"tr1"}"#,
        r#"{"responseCode":"00","responseDescription":"Accepted","requestID":"request1","rtpId":2,"transferRequestId":"tr1"}"#,
        r#"{"responseCode":"00","responseDescription":"Accepted","requestID":"request1","rtpId":1,"transferRequestId":"../wrong"}"#,
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let count = socket.read(&mut request).await.unwrap();
            assert!(std::str::from_utf8(&request[..count])
                .unwrap()
                .starts_with("POST /rtpRequest "));
            let response=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Payment-Simulator: synthetic\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let mut config = connection();
        config.base_url = format!("http://{address}/");
        let client = SimulatorClient::new(config).unwrap();
        assert_eq!(
            client
                .submit(
                    &command(),
                    &BearerToken::new("synthetic-test-token").unwrap()
                )
                .await
                .unwrap_err(),
            ConnectorError::Unknown
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn loopback_root_origins_with_or_without_a_slash_reach_the_same_provider_routes() {
    use registry_payment_simulator_connector::SimulatorClient;
    use registry_platform_httputil::client::BearerToken;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for suffix in ["/", ""] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for (route, body) in [
                (
                    "POST /rtpRequest ",
                    r#"{"responseCode":"00","responseDescription":"Accepted","requestID":"request1","rtpId":1,"transferRequestId":"tr1"}"#,
                ),
                (
                    "GET /transferRequests/tr1 ",
                    r#"{"transferRequestId":"tr1","RequestId":"request1","rtpId":1,"billId":"bill1","amount":25.50,"currency":"USD","requestStatus":"COM","paymentStatus":"PENDING","lastUpdateDate":1}"#,
                ),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let count = socket.read(&mut request).await.unwrap();
                assert!(std::str::from_utf8(&request[..count])
                    .unwrap()
                    .starts_with(route));
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Payment-Simulator: synthetic\r\nX-CorrelationID: request1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let mut config = connection();
        config.base_url = format!("http://{address}{suffix}");
        let client = SimulatorClient::new(config).unwrap();
        let token = BearerToken::new("canary-synthetic-provider-token").unwrap();
        let transfer = client.submit(&command(), &token).await.unwrap();
        assert_eq!(transfer, "tr1");
        assert_eq!(
            client
                .observe(&command(), &transfer, &token)
                .await
                .unwrap()
                .state,
            CollectionState::Pending
        );
        server.await.unwrap();
    }
}

#[test]
fn checkout_uses_only_the_simulator_origin_and_a_canonical_transfer() {
    let mut provider = connection();
    let transfer = "b9acdb62-2bd1-417c-a730-253f2031f5b2";
    assert!(provider.checkout_destination(transfer).unwrap().is_none());
    provider.return_url = Some("https://portal.example.test/return".into());
    assert_eq!(
        provider.checkout_destination(transfer).unwrap(),
        Some(format!(
            "{}/pay/{transfer}",
            provider.base_url.trim_end_matches('/')
        ))
    );
    for bad in [
        "../other",
        "//other",
        "transfer",
        "00000000-0000-0000-0000-000000000000",
    ] {
        assert!(provider.checkout_destination(bad).is_err());
    }
    provider.base_url = "https://other.example.test/".into();
    assert!(provider.checkout_destination(transfer).is_err());
}

#[test]
fn a_return_url_is_an_operator_https_address_without_query_or_credentials() {
    let mut config = connection();
    config.return_url = Some("https://portal.example.test/payments/return".into());
    assert!(config.validate().is_ok());
    for refused in [
        "http://portal.example.test/return",
        "https://portal.example.test/return?status=paid",
        "https://portal.example.test/return?",
        "https://portal.example.test/return#done",
        "https://user:secret@portal.example.test/return",
        "/payments/return",
        "",
        " https://portal.example.test/return",
    ] {
        let mut config = connection();
        config.return_url = Some(refused.into());
        assert!(config.validate().is_err(), "{refused}");
    }
    let mut long = connection();
    long.return_url = Some(format!("https://portal.example.test/{}", "a".repeat(80)));
    assert!(long.validate().is_err(), "the 100-character bound applies");
}

#[test]
fn a_return_url_is_an_optional_camel_case_member_of_the_connection() {
    let value = serde_json::json!({
        "baseUrl": "http://127.0.0.1:8099/", "tenant": "pilot", "biller": "ministry",
        "billerName": "Ministry", "callbackUrl": "https://programme.example.test/callback",
        "payerFiBic": "SIMBANK"
    });
    let omitted: SimulatorConnection = serde_json::from_value(value.clone()).unwrap();
    assert!(omitted.return_url.is_none());
    assert_eq!(
        serde_json::to_value(&omitted).unwrap(),
        value,
        "an omitted return URL keeps the retained binding shape"
    );
    let mut with_return = value;
    with_return["returnUrl"] = serde_json::json!("https://portal.example.test/payments/return");
    let parsed: SimulatorConnection = serde_json::from_value(with_return).unwrap();
    assert_eq!(
        parsed.return_url.as_deref(),
        Some("https://portal.example.test/payments/return")
    );
}

/// Accept one collection request and return its header block.
async fn submitted_headers(config: SimulatorConnection) -> String {
    use registry_payment_simulator_connector::SimulatorClient;
    use registry_platform_httputil::client::BearerToken;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 8192];
        let count = socket.read(&mut request).await.unwrap();
        let body = r#"{"responseCode":"00","responseDescription":"Accepted","requestID":"request1","rtpId":1,"transferRequestId":"tr1"}"#;
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Payment-Simulator: synthetic\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        socket.write_all(response.as_bytes()).await.unwrap();
        let text = String::from_utf8(request[..count].to_vec()).unwrap();
        text.split("\r\n\r\n").next().unwrap().to_ascii_lowercase()
    });
    let mut config = config;
    config.base_url = format!("http://{address}/");
    let client = SimulatorClient::new(config).unwrap();
    let token = BearerToken::new("synthetic-test-token").unwrap();
    assert_eq!(client.submit(&command(), &token).await.unwrap(), "tr1");
    server.await.unwrap()
}

#[tokio::test]
async fn the_configured_return_url_is_sent_as_x_return_url_and_omitted_otherwise() {
    let headers = submitted_headers(connection()).await;
    assert!(headers.contains("x-callback-url: https://programme.example.test/callback"));
    assert!(!headers.contains("x-return-url"), "{headers}");
    let mut config = connection();
    config.return_url = Some("https://portal.example.test/payments/return".into());
    let headers = submitted_headers(config).await;
    assert!(
        headers.contains("x-return-url: https://portal.example.test/payments/return"),
        "{headers}"
    );
}
