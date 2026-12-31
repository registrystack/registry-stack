// SPDX-License-Identifier: Apache-2.0
//! Set FLOW_TEST_EXTERNAL_IP to this disposable machine's non-loopback private
//! interface. Only its own ephemeral listener is contacted, under an exact CIDR.
use registry_flow::{Binding, Invocation, Kind, Observation, Package};
use registry_flow_core::Occurrence;
use registry_flow_core::{external::HttpRead, Fields};
use registry_flow_host::external::{FixedRead, ReadInstallation};
use registry_platform_config::sha256_uri;
use registry_platform_posture::Posture;
use registry_platform_yaml::{LocalId, Url};
use serde_json::json;
use std::{net::IpAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use uuid::Uuid;

fn fixture(origin: &str) -> (Package, ReadInstallation, Invocation) {
    let binding = Binding {
        destination: "outside".into(),
        audience: "urn:test:public".into(),
        role: "lookup".into(),
        kind: Kind::Read,
        owner_expiry: false,
        maximum_attempts: 3,
        retry_delay_seconds: 1,
        attempt_timeout_milliseconds: 2000,
        recovery_seconds: 60,
        receipt_seconds: 60,
        business_uniqueness: false,
    };
    let package = Package {
        institution: "city".into(),
        project: "supply".into(),
        version: "1".into(),
        package_digest: sha256_uri(b"package"),
        bytes: b"package".to_vec(),
        bindings: [("source.availability".into(), binding.clone())].into(),
    };
    let install = ReadInstallation {
        process: "search".into(),
        step: "check".into(),
        operation: "source.availability".into(),
        recipient: LocalId::new("districts").unwrap(),
        destination: binding.destination.clone(),
        settings: [("version".into(), "2".into())].into(),
        origin: Url::new(origin).unwrap(),
        posture: Posture::Production,
        allowed_private_cidrs: vec![],
        maximum_response_bytes: 128,
    };
    let run = Uuid::new_v4();
    let occurrence = Occurrence {
        run: run.to_string(),
        step: install.step.clone(),
        scope: vec![],
    };
    let request = Invocation {
        run,
        step: install.step.clone(),
        operation: install.operation.clone(),
        operation_key: occurrence
            .effect(
                &package.institution,
                &package.project,
                &install.operation,
                &binding.destination,
                "business",
            )
            .unwrap(),
        destination: binding.destination,
        audience: binding.audience,
        service_role: binding.role,
        binding_revision: package.binding_revision().unwrap(),
        call: json!({"step":"check","operation":"source.availability","version":"2",
            "values":{"district":"North / 南","period":5}}),
        protected: json!({"process":"search","procedure":"search","occurrence":occurrence,"unrelated":"must-stay-local"}),
        deadline_seconds: None,
    };
    (package, install, request)
}

fn availability() -> (HttpRead, Fields, Fields) {
    let mapping = json!({
        "method":"GET","path":"/availability/{district}",
        "query":[{"name":"period","value":{"from":"period"}}],
        "headers":{"Accept":{"value":"application/json"}},
        "responses":{"200":{"status":"found","fields":{"open":{"pointer":"/available","type":"boolean"}}},
                     "404":{"status":"absent"}},"afterBudget":"not-checked"
    });
    let inputs = json!({"district":{"type":"string","maximumLength":48},
                      "period":{"type":"integer","minimum":1,"maximum":12}});
    let outputs = json!({"status":{"type":"code","codes":["found","absent","not-checked"]},
                       "open":{"type":"boolean","on":["found"]}});
    (
        serde_json::from_value(mapping).unwrap(),
        serde_json::from_value(inputs).unwrap(),
        serde_json::from_value(outputs).unwrap(),
    )
}

fn reader(
    package: &Package,
    install: ReadInstallation,
    read: (HttpRead, Fields, Fields),
) -> registry_flow::Result<FixedRead> {
    FixedRead::new(
        package,
        &package.binding_revision()?,
        install,
        read.0,
        read.1,
        read.2,
    )
}

#[test]
fn installation_requires_a_fixed_authorized_read_origin() {
    let (pkg, install, _) = fixture("https://peer.example");
    assert!(reader(&pkg, install, availability()).is_ok());
    for origin in [
        "http://peer.example",
        "https://localhost",
        "https://127.0.0.1",
        "https://[::1]",
        "https://169.254.169.254",
        "https://224.0.0.1",
        "https://10.0.0.1",
        "https://peer.example/v1",
        "https://peer.example/?q=1",
        "https://peer.example/#a",
    ] {
        let (pkg, install, _) = fixture(origin);
        assert!(reader(&pkg, install, availability()).is_err());
    }
}

/// The only thread that can look up an address is busy until the limit.
#[test]
fn an_address_check_that_runs_out_of_time_is_no_refusal() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (release, held) = std::sync::mpsc::channel::<()>();
    runtime.spawn_blocking(move || held.recv());
    runtime.block_on(async {
        let (package, install, request) = fixture("https://peer.example");
        let owner = reader(&package, install, availability()).unwrap();
        assert!(matches!(
            owner.observe(&request).await,
            Observation::Unknown
        ));
    });
    release.send(()).unwrap();
}

// Count connections and check the actual wire request, without printing it.
async fn exchange(
    listener: &TcpListener,
    read: &FixedRead,
    request: &Invocation,
    target: &str,
    accept: &str,
    response: &str,
) -> Observation {
    let serve = async {
        let (mut stream, _) = timeout(Duration::from_secs(30), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut packet = Vec::new();
        while !packet.ends_with(b"\r\n\r\n") {
            assert!(packet.len() < 8192);
            packet.push(stream.read_u8().await.unwrap());
        }
        let wire = std::str::from_utf8(&packet).unwrap();
        assert!(wire.starts_with(&format!("GET {target} HTTP/1.1\r\n")));
        let names = wire
            .lines()
            .skip(1)
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (name, value) = line.split_once(':').unwrap();
                if name.eq_ignore_ascii_case("accept") {
                    assert!(value.trim() == accept)
                }
                name.to_ascii_lowercase()
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert!(names == ["accept".into(), "host".into()].into());
        stream.write_all(response.as_bytes()).await.unwrap();
    };
    let (observation, ()) = tokio::join!(read.observe(request), serve);
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    observation
}

#[tokio::test]
async fn one_real_request_per_observation() {
    let Ok(ip) = std::env::var("FLOW_TEST_EXTERNAL_IP") else {
        eprintln!("No disposable private interface selected. External HTTP was not exercised.");
        return;
    };
    let (listener, pkg, install, request) = local_fixture(&ip).await;
    let read = reader(&pkg, install.clone(), availability()).unwrap();
    let result=exchange(&listener,&read,&request,"/availability/North%20%2F%20%E5%8D%97?period=5","application/json",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"available\":true,\"private\":\"omit\"}").await;
    let Observation::Confirmed {
        output,
        evidence,
        completed_at: None,
    } = result
    else {
        panic!("missing projection")
    };
    assert!(output == json!({"status":"found","open":true}));
    assert!(evidence["key"] == request.operation_key && evidence["recipient"] == "districts");
    assert!(evidence["responseDigest"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert!(!evidence.to_string().contains("omit"));
    println!("Confirmed one typed projection from one independent HTTP request.");

    for change in [
        ("serviceRole", json!("other")),
        ("operation", json!("other")),
        ("step", json!("other")),
        ("bindingRevision", json!("other")),
        ("audience", json!("other")),
        ("destination", json!("other")),
        ("operationKey", json!(sha256_uri(b"other"))),
        ("run", json!(Uuid::new_v4())),
        ("protected", json!({"process":"other"})),
        ("deadlineSeconds", json!(10)),
    ] {
        let mut changed = serde_json::to_value(&request).unwrap();
        changed[change.0] = change.1;
        let changed = serde_json::from_value(changed).unwrap();
        assert!(matches!(read.observe(&changed).await, Observation::Denied));
    }
    for (path, value) in [
        ("/version", json!("1")),
        ("/operation", json!("wrong")),
        ("/step", json!("other")),
        ("/values/period", json!(15)),
        ("/values/period", json!("5")),
        ("/values/district", json!("..")),
        ("/values/district", json!("..;")),
        ("/values/district", json!("..;x=1")),
        ("/values/district", json!("../admin")),
        ("/values/district", json!("a/../b")),
        ("/values/district", json!(r"..\x")),
        ("/values/district", json!(".;")),
        ("/values/district", json!("./a")),
        ("/values/district", json!("a/..")),
        ("/values/district", json!("a/..;x/b")),
        ("/values/district", json!(r"a\..\b")),
    ] {
        let mut changed = request.clone();
        *changed.call.pointer_mut(path).unwrap() = value;
        assert!(matches!(
            read.observe(&changed).await,
            Observation::Denied | Observation::Invalid
        ));
    }
    let mut changed = request.clone();
    changed.call["values"]["extra"] = json!("no");
    assert!(matches!(
        read.observe(&changed).await,
        Observation::Denied | Observation::Invalid
    ));
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
    println!("Invalid bindings or projections caused zero connections.");
    for (district, encoded) in [
        ("2026/12", "2026%2F12"),
        ("a..b", "a..b"),
        ("report.pdf", "report.pdf"),
        ("...", "..."),
        ("..a", "..a"),
        ("a;..", "a;.."),
        (".hidden", ".hidden"),
        ("a;x=1", "a;x=1"),
    ] {
        let mut changed = request.clone();
        changed.call["values"]["district"] = json!(district);
        let result = exchange(
            &listener,
            &read,
            &changed,
            &format!("/availability/{encoded}?period=5"),
            "application/json",
            "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(matches!(result, Observation::Confirmed { .. }));
    }
    let target = "/availability/North%20%2F%20%E5%8D%97?period=5";
    let cases = [
        (404, "", "", "absent"),
        (404, "Content-Type: application/json\r\n", "{", "unknown"),
        (
            200,
            "Content-Type: application/json\r\n",
            "{\"available\":1}",
            "unknown",
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            "{\"available\":true,\"available\":false}",
            "unknown",
        ),
        (200, "Content-Type: application/json\r\n", "{}", "unknown"),
        (
            200,
            "Content-Type: application/json\r\n",
            "{\"available\":true,\"extra\":9007199254740993}",
            "unknown",
        ),
        (
            200,
            "Content-Type: text/plain\r\n",
            "{\"available\":true}",
            "unknown",
        ),
        (
            200,
            "Content-Encoding: gzip\r\nContent-Type: application/json\r\n",
            "{\"available\":true}",
            "unknown",
        ),
        (
            200,
            "Content-Type: application/json\r\nContent-Length: 500\r\n",
            "",
            "unknown",
        ),
        (
            200,
            "Content-Type: application/json\r\nContent-Length: 60\r\n",
            "{\"available\":true}",
            "unknown",
        ),
        (307, "Location: /other\r\n", "", "unknown"),
        (401, "", "", "denied"),
        (403, "", "", "denied"),
        (408, "", "", "unknown"),
        (429, "", "", "unknown"),
        (503, "", "", "unknown"),
        (202, "", "", "unknown"),
    ];
    for (code, headers, body, expected) in cases {
        let response = format!("HTTP/1.1 {code} Test\r\nConnection: close\r\n{headers}\r\n{body}");
        let observed = exchange(
            &listener,
            &read,
            &request,
            target,
            "application/json",
            &response,
        )
        .await;
        let disposition = match observed {
            Observation::Confirmed { output, .. } if output == json!({"status":"absent"}) => {
                "absent"
            }
            Observation::Denied => "denied",
            Observation::Unknown => "unknown",
            _ => panic!("unexpected business outcome"),
        };
        assert_eq!(disposition, expected, "HTTP {code}");
    }
    println!("{} additional single-attempt exchanges including malformed, redirected, denied and transient responses.",cases.len());

    let mut pkg = pkg;
    let mut install = install;
    let mut request = request;
    let operation = "other.level";
    let binding = pkg.bindings.remove(&install.operation).unwrap();
    pkg.bindings.insert(operation.into(), binding);
    install.operation = operation.into();
    request.operation = operation.into();
    let occurrence: Occurrence =
        serde_json::from_value(request.protected["occurrence"].clone()).unwrap();
    request.operation_key = occurrence
        .effect(
            &pkg.institution,
            &pkg.project,
            operation,
            "outside",
            "business",
        )
        .unwrap();
    request.binding_revision = pkg.binding_revision().unwrap();
    request.call["operation"] = json!(operation);
    request.call["values"] = json!({"year":2026,"region":"a+b","confirmed":true});
    let second = reader(&pkg, install, second_mapping()).unwrap();
    let target = "/reports/2026/level?tag=north+%26+west&tag=a%2Bb&flag=true";
    for (code, header, body, expected) in [
        (
            200,
            "X-Unit: cm\r\n",
            "high",
            Some(json!({"status":"reported","unit":"cm","level":"high"})),
        ),
        (204, "", "", Some(json!({"status":"empty"}))),
        (200, "X-Unit: cm\r\nX-Unit: cm\r\n", "high", None),
        (200, "X-Unit: cms\r\n", "low", None),
        (200, "X-Unit: cm\r\n", "fair", None),
        (200, "", "high", None),
    ] {
        let wire=format!("HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Type: text/plain; charset=UTF-8\r\n{header}\r\n{body}");
        let result = exchange(&listener, &second, &request, target, "text/plain", &wire).await;
        match expected {
            Some(want) => {
                assert!(matches!(result,Observation::Confirmed{output,..} if output==want))
            }
            None => assert!(matches!(result, Observation::Unknown)),
        }
    }
    println!("Six independent text/header exchanges checked a second mapping, repeated query names and bounded fields.");
}

#[test]
fn consent_limits_and_version_are_not_supplied_by_the_request() {
    let (mut pkg, mut install, _) = fixture("https://peer.example");
    let (mapping, inputs, outputs) = availability();
    assert!(FixedRead::new(&pkg, "wrong", install.clone(), mapping, inputs, outputs).is_err());
    install.destination = "unapproved".into();
    assert!(reader(&pkg, install.clone(), availability()).is_err());
    install.destination = "outside".into();
    install.settings.insert("url".into(), "bad".into());
    assert!(reader(&pkg, install.clone(), availability()).is_err());
    install.settings.remove("url");
    install.maximum_response_bytes = 0;
    assert!(reader(&pkg, install.clone(), availability()).is_err());
    install.maximum_response_bytes = 128;
    pkg.bindings
        .get_mut(&install.operation)
        .unwrap()
        .attempt_timeout_milliseconds = 0;
    assert!(reader(&pkg, install.clone(), availability()).is_err());
    pkg.bindings
        .get_mut(&install.operation)
        .unwrap()
        .attempt_timeout_milliseconds = 100;
    pkg.bindings.get_mut(&install.operation).unwrap().kind = Kind::Exclusive;
    assert!(reader(&pkg, install, availability()).is_err());

    let (pkg, mut install, _) = fixture("http://10.2.3.4");
    install.posture = Posture::Development;
    assert!(reader(&pkg, install.clone(), availability()).is_err());
    install
        .allowed_private_cidrs
        .push("10.2.3.5/32".parse().unwrap());
    assert!(reader(&pkg, install.clone(), availability()).is_err());
    install
        .allowed_private_cidrs
        .push("10.2.3.4/32".parse().unwrap());
    install.posture = Posture::Production;
    assert!(reader(&pkg, install, availability()).is_err());
}

fn second_mapping() -> (HttpRead, Fields, Fields) {
    let mapping = json!({
        "method":"GET","path":"/reports/{year}/level",
        "query":[{"name":"tag","value":{"value":"north & west"}},
                 {"name":"tag","value":{"from":"region"}},
                 {"name":"flag","value":{"from":"confirmed"}}],
        "headers":{"Accept":{"value":"text/plain"}},
        "responses":{"200":{"status":"reported","fields":{
            "level":{"type":"code","codes":["high","low"],"body":"text"},
            "unit":{"type":"string","header":"X-Unit"}
        }},"default":{"status":"empty"}},"afterBudget":"deferred"
    });
    let inputs = json!({"year":{"type":"integer","minimum":2020,"maximum":2050},
                      "region":{"type":"string","maximumLength":30},
                      "confirmed":{"type":"boolean"}});
    let outputs = json!({"status":{"type":"code","codes":["reported","empty","deferred"]},
                       "level":{"type":"code","codes":["high","low","fair"],"on":["reported"]},
                       "unit":{"type":"string","maximumLength":2,"on":["reported"]}});
    (
        serde_json::from_value(mapping).unwrap(),
        serde_json::from_value(inputs).unwrap(),
        serde_json::from_value(outputs).unwrap(),
    )
}

async fn local_fixture(ip: &str) -> (TcpListener, Package, ReadInstallation, Invocation) {
    let ip: IpAddr = ip.parse().unwrap();
    assert!(registry_platform_httputil::loopback::private_address_eligible(ip));
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let (pkg, mut install, request) =
        fixture(&format!("http://{}", listener.local_addr().unwrap()));
    install.posture = Posture::Development;
    install.allowed_private_cidrs.push(
        format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })
            .parse()
            .unwrap(),
    );
    (listener, pkg, install, request)
}

#[tokio::test]
async fn a_stalled_read_retains_uncertainty_and_has_no_second_attempt() {
    let Ok(ip) = std::env::var("FLOW_TEST_EXTERNAL_IP") else {
        eprintln!("No disposable private interface selected. Timeout was not exercised.");
        return;
    };
    let (listener, mut pkg, install, mut request) = local_fixture(&ip).await;
    pkg.bindings
        .get_mut(&install.operation)
        .unwrap()
        .attempt_timeout_milliseconds = 500;
    request.binding_revision = pkg.binding_revision().unwrap();
    let read = reader(&pkg, install, availability()).unwrap();
    let stall = async {
        let (mut stream, _) = timeout(Duration::from_secs(30), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut wire = Vec::new();
        while !wire.ends_with(b"\r\n\r\n") {
            assert!(wire.len() < 8192);
            wire.push(stream.read_u8().await.unwrap());
        }
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 18\r\n\r\n{",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(750)).await;
    };
    let (observation, ()) = tokio::join!(read.observe(&request), stall);
    assert!(matches!(observation, Observation::Unknown));
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
    println!("Stalled response yielded Unknown after one request.");
}

#[test]
fn the_operator_can_install_an_explicit_read_without_a_token() {
    use registry_flow_host::installation::Installation;
    let bytes = include_bytes!(
        "../../../products/flow/examples/district-hours/contracts/providers/partner.hours.json"
    );
    let digest = sha256_uri(bytes);
    let doc = json!({"capabilityVersion":2,"secretProviders":{"environment":{}},
        "providers":{"directory":{"provider":"partner.hours","contractRef":"secret:env/HOURS_EXPORT",
        "expectedDigest":digest,"audience":"partner","endpoint":"http://10.2.3.4",
        "operations":{"hours":{"role":"hours-reader","profile":"hours","attemptTimeoutMilliseconds":3000,
            "variants":[{"settings":{"version":"1"},"external":{"allowedPrivateCidrs":["10.2.3.4/32"],"maximumResponseBytes":4096}}]}}}},
        "hooks":{}});
    let binding = |d: serde_json::Value| {
        let config: Installation =
            serde_json::from_value(d).map_err(|_| registry_flow::Error::Invalid)?;
        config.binding("directory.hours", bytes)
    };
    let offered = binding(doc.clone()).unwrap();
    assert!(
        offered.kind == Kind::Read && offered.maximum_attempts == 2 && !offered.business_uniqueness
    );
    for changed in [
        "credential",
        "handler",
        "profile",
        "second",
        "version",
        "limit",
    ] {
        let mut d = doc.clone();
        let g = &mut d["providers"]["directory"]["operations"]["hours"];
        match changed {
            "credential" => g["tokenRef"] = json!("secret:env/PRODUCT_BEARER"),
            "handler" => {
                g["variants"][0].as_object_mut().unwrap().remove("external");
            }
            "profile" => d["capabilityVersion"] = json!(1),
            "second" => {
                g["variants"][0]["delivery"] =
                    json!({"type":"render","packageDigest":digest,"data":{}})
            }
            "version" => g["variants"][0]["settings"]["version"] = json!("other"),
            _ => g["variants"][0]["external"]["maximumResponseBytes"] = json!(0),
        }
        assert!(binding(d).is_err(), "{changed}");
    }
}
