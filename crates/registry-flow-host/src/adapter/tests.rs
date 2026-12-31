// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_platform_httputil::client::StaticToken;
use uuid::Uuid;

pub(crate) fn config() -> Config {
    serde_json::from_value(json!({
        "contractDigest":sha256_uri(b"artifacts"),
        "nativeBindingDigest":sha256_uri(b"grant"),
        "guaranteeSeconds":600
    }))
    .unwrap()
}

fn operation() -> Value {
    json!({
        "activity":"call-external", "recipient":"inspections", "purpose":"booking",
        "settings":{"operationName":"inspection.book","version":"1"},
        "inputs":{"applicationRef":{"type":"reference","basis":"confirmed"}},
        "origins":{"applicationRef":{"group":"application","field":"id","provider":"breg.applications","operation":"read"}},
        "outputs":{"status":{"type":"code","codes":["booked","unavailable"],"basis":"confirmed"},
            "bookingId":{"type":"reference","basis":"confirmed","on":["booked"]}},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"business-key",
            "maximumAttempts":3,"retryDelaySeconds":2,"windowSeconds":60,"evidenceSeconds":600}
    })
}

#[test]
fn one_named_operation_requires_close_single_retry_owner_and_confirmed_input() {
    let check = |value| check_contract(&config(), &serde_json::from_value(value).unwrap());
    check(operation()).unwrap();
    for (path, replacement) in [
        ("/activity", json!("read-record")),
        ("/inputs/applicationRef/basis", json!("proposed")),
        ("/inputs/applicationRef/type", json!("string")),
        ("/settings/operationName", json!("inspection.cancel")),
        ("/settings/version", json!("2")),
        (
            "/outputs/status/codes",
            json!(["accepted", "booked", "unavailable"]),
        ),
        ("/outputs/bookingId/on", json!([])),
        ("/recovery/method", json!("read")),
        ("/recovery/protection", json!("none")),
        ("/recovery/settlement", json!("manual")),
        ("/recovery/settlement", Value::Null),
        ("/recovery/evidenceSeconds", json!(601)),
        ("/recovery/windowSeconds", json!(601)),
    ] {
        let mut op = operation();
        *op.pointer_mut(path).unwrap() = replacement;
        assert!(check(op).is_err(), "{path}");
    }
    let mut op = operation();
    op["origins"]["applicationRef"]["basis"] = json!("proposed");
    assert!(check(op).is_err());
    let mut op = operation();
    op["origins"] = json!({});
    assert!(check(op).is_err());
    let mut op = operation();
    op["outputs"]["payload"] = json!({"type":"string","basis":"confirmed"});
    assert!(check(op).is_err());
    let mut op = operation();
    op["inputs"]["command"] = json!({"type":"string"});
    assert!(check(op).is_err());
    let mut op = operation();
    op["settings"]["retryOwner"] = json!("facade");
    assert!(check(op).is_err());
    let mut op = operation();
    op["recovery"]["reconciliationIntervalSeconds"] = json!(30);
    assert!(check(op).is_err());
    assert!(serde_json::from_value::<Config>(json!({
        "contractDigest":sha256_uri(b"artifacts"),"nativeBindingDigest":sha256_uri(b"grant"),
        "guaranteeSeconds":600,"retryOwner":"facade"
    }))
    .is_err());
}

#[test]
fn receipts_are_exact_even_when_the_gateway_claims_success() {
    let key = sha256_uri(b"one");
    let digest = sha256_uri(b"request");
    let receipt = json!({"receipt":{"request_key":key,"request_digest":digest,"id":"v1","source_status":201}});
    let read = |mode, status, body| classify(mode, status, body, &key, &digest, true);
    let Observation::Confirmed {
        output, evidence, ..
    } = read(Mode::Dispatch, 201, receipt.clone())
    else {
        panic!("no commit")
    };
    assert_eq!(output, json!({"status":"booked","bookingId":"v1"}));
    let mut recovered = receipt.clone();
    recovered["receipt"]["source_status"] = json!(200);
    for mode in [Mode::Lookup, Mode::Close] {
        let Observation::Confirmed {
            evidence: proof, ..
        } = read(mode, 200, recovered.clone())
        else {
            panic!("missing receipt")
        };
        assert_eq!(proof, evidence);
    }
    for (field, wrong) in [
        ("request_key", json!(sha256_uri(b"other"))),
        ("request_digest", json!(sha256_uri(b"wrong"))),
        ("id", json!("")),
        ("source_status", json!(202)),
        ("unrelated", json!("value")),
    ] {
        let mut body = receipt.clone();
        body["receipt"][field] = wrong;
        assert!(matches!(
            read(Mode::Dispatch, 201, body),
            Observation::Invalid
        ));
    }
    for status in [200, 202, 204] {
        assert!(!matches!(
            read(Mode::Dispatch, status, receipt.clone()),
            Observation::Confirmed { .. } | Observation::Accepted(_)
        ));
    }
    assert!(matches!(
        read(Mode::Lookup, 404, json!({})),
        Observation::Unknown
    ));
    assert!(matches!(
        read(Mode::Dispatch, 409, json!({})),
        Observation::Unknown
    ));
    assert!(!matches!(
        read(Mode::Close, 410, json!({})),
        Observation::Closed { .. }
    ));
    let problem = |code: &str, status: u16| json!({"receipt":{"request_key":key,"request_digest":digest,"code":code,"source_status":status}});
    assert!(matches!(
        read(Mode::Dispatch, 201, problem("duplicate_key", 409)),
        Observation::Unknown
    ));
    assert!(
        matches!(read(Mode::Dispatch,201,problem("slot_taken",409)),Observation::Confirmed {output,..} if output==json!({"status":"unavailable"}))
    );
    assert!(matches!(
        classify(
            Mode::Dispatch,
            201,
            problem("slot_taken", 409),
            &key,
            &digest,
            false
        ),
        Observation::Unknown
    ));
    for mode in [Mode::Lookup, Mode::Close] {
        assert!(!matches!(
            read(mode, 200, problem("slot_taken", 409)),
            Observation::Confirmed { .. }
        ));
    }
    assert!(
        matches!(read(Mode::Close,200,problem("key_retired",410)),Observation::Closed {evidence} if evidence["key"]==key && evidence["prevented"]==true)
    );
    let mut wrong = problem("key_retired", 410);
    wrong["receipt"]["request_digest"] = json!(sha256_uri(b"wrong"));
    assert!(!matches!(
        read(Mode::Close, 200, wrong),
        Observation::Closed { .. }
    ));
    assert!(!matches!(
        read(Mode::Dispatch, 201, problem("key_retired", 410)),
        Observation::Closed { .. }
    ));
}

pub(crate) fn binding() -> Binding {
    Binding {
        destination: "inspection".into(),
        audience: "registry-adapter-test".into(),
        role: "inspector".into(),
        kind: Kind::Other,
        owner_expiry: false,
        maximum_attempts: 3,
        retry_delay_seconds: 2,
        attempt_timeout_milliseconds: 5000,
        recovery_seconds: 60,
        receipt_seconds: 600,
        business_uniqueness: true,
    }
}

// Exercise the installation interface using the existing checked register
// producer. The booking step is local to this test, outside shared wiring.
pub(crate) fn owner(cfg: &Config, b: &Binding, port: u16, token: &str) -> Result<Arc<dyn Owner>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/flow/examples/renewal");
    let plan = registry_flow_core::load(path).unwrap().plan;
    let process = &plan.processes["renewal"];
    let mut op = operation();
    op["origins"]["applicationRef"]["provider"] = json!("breg.licensing");
    op["origins"]["applicationRef"]["field"] = json!("licence");
    let op: Operation = serde_json::from_value(op)?;
    let mut step = process.steps["renew"].clone();
    step.id = "book".into();
    step.reference = "partner.book".into();
    step.settings = op.settings.clone();
    step.roles = [("application".into(), "read.licence".into())].into();
    step.inputs = [(
        "applicationRef".into(),
        Mapping::From("read.licence".into()),
    )]
    .into();
    install(
        cfg,
        Context {
            plan: &plan,
            process,
            step: &step,
            operation: &op,
            binding: b,
            profile: "inspector".into(),
            endpoint: format!("http://127.0.0.1:{port}").parse().unwrap(),
            token: Arc::new(StaticToken::new(token).unwrap()),
            peer: PeerPolicy::AcceptDevelopmentPeer,
            database: None,
            proposed: true,
            resolver: Arc::new(registry_platform_config::SecretResolver::disabled()),
            connections: &Default::default(),
        },
    )
}

pub(crate) fn invocation(id: u128, application: &str) -> Invocation {
    let run = Uuid::from_u128(id);
    let place = |step: &str| Occurrence {
        run: run.to_string(),
        scope: vec![],
        step: step.to_owned(),
    };
    let key = |step: &str, op: &str, dest: &str| {
        place(step)
            .effect("synthetic", "permits", op, dest, "business")
            .unwrap()
    };
    let b = binding();
    Invocation {
        run,
        step: "book".into(),
        operation: "partner.book".into(),
        operation_key: key("book", "partner.book", &b.destination),
        destination: b.destination,
        audience: b.audience,
        service_role: b.role,
        binding_revision: sha256_uri(b"synthetic"),
        call: json!({"step":"book","operation":"partner.book","operationName":"inspection.book",
            "version":"1","values":{"applicationRef":application}}),
        protected: json!({"step":"book","process":"renewal","procedure":"renewal","occurrence":place("book"),
            "roles":{"application":"read.licence"},"occurrenceRoles":{"application":[place("read").key().unwrap()]},
            "steps":{"read":{"operation":"register.read",
                "occurrence":place("read"),"procedure":"renewal","operationKey":key("read","register.read","register"),
                "evidence":{"receipt":"verified"},"output":{"licence":application}}}}),
        deadline_seconds: None,
    }
}

#[tokio::test]
async fn round_source_binds_booking_to_the_selected_application() {
    use registry_flow_core::Frame;
    let owner = owner(&config(), &binding(), 1, "synthetic").unwrap();
    let mut req = invocation(1, "private-reference");
    let current = Occurrence {
        run: req.run.to_string(),
        step: req.step.clone(),
        scope: vec![Frame::Pass {
            site: "again".into(),
            pass: 2,
        }],
    };
    req.protected["occurrence"] = json!(current);
    req.operation_key = current
        .effect(
            "synthetic",
            "permits",
            &req.operation,
            &req.destination,
            "business",
        )
        .unwrap();
    assert!(owner.prepare(&req).await.unwrap().is_some());
    for wrong in [
        Frame::Pass {
            site: "again".into(),
            pass: 1,
        },
        Frame::Branch {
            site: "fork".into(),
            edge: "other".into(),
        },
    ] {
        let mut swapped = req.clone();
        swapped.protected["steps"]["read"]["occurrence"]["scope"] = json!([wrong]);
        assert!(matches!(owner.prepare(&swapped).await, Err(Error::Invalid)));
    }
}

#[tokio::test]
async fn stale_evidence_and_unapproved_variations_fail_before_transport() {
    let mut b = binding();
    b.business_uniqueness = false;
    assert!(owner(&config(), &b, 1, "synthetic").is_err());
    let mut b = binding();
    b.maximum_attempts = 4;
    assert!(owner(&config(), &b, 1, "synthetic").is_err());
    let owner = owner(&config(), &binding(), 1, "synthetic").unwrap();
    let mut req = invocation(1, "private-reference");
    let prepared = owner.prepare(&req).await.unwrap().unwrap();
    assert!(!prepared.to_string().contains("private-reference"));
    assert!(matches!(
        owner.observe(&req, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
    req.protected["prepared"] = prepared;
    for (path, value) in [
        ("/bindingRevision", json!("different")),
        ("/operationKey", json!(sha256_uri(b"changed"))),
        ("/call/values/applicationRef", json!("different")),
        ("/call/values/action", json!("cancel")),
        (
            "/protected/steps/read/operationKey",
            json!(sha256_uri(b"other")),
        ),
        (
            "/protected/steps/read/occurrence/run",
            json!(Uuid::new_v4()),
        ),
        (
            "/protected/steps/read/evidence",
            json!({"receipt":"replaced"}),
        ),
        ("/protected/roles/application", json!("other.licence")),
        ("/protected/prepared/digest", json!(sha256_uri(b"changed"))),
        ("/audience", json!("different")),
        ("/serviceRole", json!("different")),
        ("/destination", json!("different")),
    ] {
        let mut v = json!(req);
        let (base, name) = path.rsplit_once('/').unwrap();
        v.pointer_mut(base).unwrap()[name] = value;
        let changed = serde_json::from_value(v).unwrap();
        assert!(
            matches!(
                owner.observe(&changed, Mode::Dispatch, None).await,
                Observation::Invalid
            ),
            "{path}"
        );
    }
    let acceptance = Acceptance {
        binding: json!({}),
        created_at: chrono::Utc::now(),
        due_at: None,
        available_until: chrono::Utc::now(),
    };
    assert!(matches!(
        owner.observe(&req, Mode::Lookup, Some(&acceptance)).await,
        Observation::Invalid
    ));
    assert!(matches!(
        owner.observe(&req, Mode::ResumeUpload, None).await,
        Observation::Invalid
    ));
}

#[tokio::test]
#[ignore = "run from postgres_native_binding with a disposable signed machine grant"]
async fn live() {
    let input = |name: &str| std::env::var(name).unwrap();
    let port = input("INSPECTION_PORT").parse().unwrap();
    let token = input("INSPECTION_TOKEN");
    let cfg: Config = serde_json::from_value(json!({
        "contractDigest":input("INSPECTION_CONTRACT"),"nativeBindingDigest":input("INSPECTION_PIN"),
        "guaranteeSeconds":86400
    }))
    .unwrap();
    let installed = owner(&cfg, &binding(), port, &token).unwrap();
    installed.preflight().await.unwrap();
    let mut req = invocation(1, "lost");
    if input("INSPECTION_PHASE") == "send" {
        installed.access(&req).await.unwrap();
        req.protected["prepared"] = installed.prepare(&req).await.unwrap().unwrap();
        // The parent places both processes in the same private temporary
        // directory. Recovery must use the exact bytes saved before dispatch.
        let saved = std::fs::File::create_new("prepared.json").unwrap();
        serde_json::to_writer(saved, &req.protected["prepared"]).unwrap();
        req.protected["dispatchAttempt"] = json!(1);
        assert!(matches!(
            installed.observe(&req, Mode::Dispatch, None).await,
            Observation::Unknown
        ));
        return;
    }
    req.protected["prepared"] =
        serde_json::from_slice(&std::fs::read("prepared.json").unwrap()).unwrap();
    installed.access(&req).await.unwrap();
    let weak_owner = owner(&cfg, &binding(), port, &input("INSPECTION_REVOKED")).unwrap();
    assert!(matches!(weak_owner.preflight().await, Err(Error::Denied)));
    for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
        assert!(matches!(
            weak_owner.observe(&req, mode, None).await,
            Observation::Denied
        ));
    }
    let mut wrong = cfg.clone();
    wrong.native_binding_digest = Digest::new(sha256_uri(b"other")).unwrap();
    assert!(matches!(
        owner(&wrong, &binding(), port, &token)
            .unwrap()
            .preflight()
            .await,
        Err(Error::Denied)
    ));
    let mut shorter = cfg.clone();
    shorter.guarantee_seconds = serde_json::from_value(json!(600)).unwrap();
    assert!(matches!(
        owner(&shorter, &binding(), port, &token)
            .unwrap()
            .preflight()
            .await,
        Err(Error::Incompatible)
    ));

    assert!(matches!(
        installed.observe(&req, Mode::Lookup, None).await,
        Observation::NoReceipt
    ));
    req.protected["dispatchAttempt"] = json!(2);
    assert!(matches!(
        installed.observe(&req, Mode::Dispatch, None).await,
        Observation::Unknown
    ));
    let observed = installed.observe(&req, Mode::Lookup, None).await;
    let Observation::Confirmed {
        output, evidence, ..
    } = observed
    else {
        panic!("no original proof")
    };
    assert_eq!(output, json!({"status":"booked","bookingId":"visit-1"}));
    assert!(!evidence.to_string().contains("lost"));
    assert!(matches!(installed.observe(&req,Mode::Close,None).await,
        Observation::Confirmed{output:reply,evidence:proof,..} if output==reply && evidence==proof));

    let mut taken = invocation(2, "taken");
    taken.protected["prepared"] = installed.prepare(&taken).await.unwrap().unwrap();
    taken.protected["dispatchAttempt"] = json!(1);
    assert!(
        matches!(installed.observe(&taken,Mode::Dispatch,None).await,
        Observation::Confirmed{output,..} if output==json!({"status":"unavailable"}))
    );
    for attempt in [json!(2), json!(0), json!(true), json!("1"), Value::Null] {
        taken.protected["dispatchAttempt"] = attempt;
        assert!(matches!(
            installed.observe(&taken, Mode::Dispatch, None).await,
            Observation::Unknown
        ));
    }
    taken
        .protected
        .as_object_mut()
        .unwrap()
        .remove("dispatchAttempt");
    assert!(matches!(
        installed.observe(&taken, Mode::Dispatch, None).await,
        Observation::Unknown
    ));

    let mut normal = invocation(4, "application-é");
    normal.protected["prepared"] = installed.prepare(&normal).await.unwrap().unwrap();
    normal.protected["dispatchAttempt"] = json!(1);
    let Observation::Confirmed {
        output, evidence, ..
    } = installed.observe(&normal, Mode::Dispatch, None).await
    else {
        panic!("missing original confirmation")
    };
    assert_eq!(output, json!({"status":"booked","bookingId":"visit-2"}));
    assert!(!evidence.to_string().contains("application-é"));
    normal.protected["dispatchAttempt"] = json!(2);
    for mode in [Mode::Dispatch, Mode::Lookup] {
        assert!(matches!(installed.observe(&normal,mode,None).await,
            Observation::Confirmed{output:reply,evidence:proof,..} if reply==output && proof==evidence));
    }

    let mut stopped = invocation(3, "never-send");
    stopped.protected["prepared"] = installed.prepare(&stopped).await.unwrap().unwrap();
    assert!(matches!(installed.observe(&stopped,Mode::Close,None).await,
        Observation::Closed{evidence} if evidence["key"]==stopped.operation_key && evidence["prevented"]==true));
}

#[test]
fn even_a_consistently_pinned_export_must_include_exactly_one_lookup_and_both_commands() {
    let write = |name: &str, id: &str, method: &str| {
        json!({
            "method":method,"operationId":format!("{name}.book"),"bindingId":id,"version":"1",
            "profileOperationId":name,"effect":"write","support":"unserved",
            "reasonCode":"adapter.operation.gateway-write-disabled"
        })
    };
    let contract = json!({
        "profileVersion":"1","project":{"id":"inspection","version":"1"},
        "authentication":{"scheme":"bearer","audience":"adapter","clientAdmission":"allowlist"},
        "authority":{"callerMode":"trusted-machine"},
        "operations":[{"id":"lookup.book","bindingId":"lookup","version":"1","method":"GET",
            "effect":"read","path":"/v1/inspection/book/by-request/{key}","support":"served","successStatus":200}],
        "unserved":[write("inspection","create","POST"),write("settle","settle","PUT")]
    });
    let check = |contract: Value| {
        let mut reply = json!({"apiVersion":"id.registrystack.org/formats/adapter/effective-contract/v1alpha1",
            "kind":"AdapterEffectiveContract","domain":"registry-adapter/effective-contract/v1alpha1","contract":contract});
        let pin = Digest::new(digest(&reply).unwrap()).unwrap();
        reply.as_object_mut().unwrap().remove("domain");
        reply["digest"] = json!(pin);
        client::check_manifest(&reply, "adapter", &pin)
    };
    check(contract.clone()).unwrap();
    for (path, value) in [
        ("/authority/callerMode", json!("end-user")),
        ("/authentication/audience", json!("other")),
        ("/operations", json!([])),
        ("/operations/0/successStatus", json!(202)),
        ("/unserved/1/method", json!("POST")),
        ("/unserved/1/reasonCode", json!("unsupported")),
        ("/unserved", json!([contract["unserved"][0]])),
        (
            "/unserved",
            json!([
                contract["unserved"][0],
                contract["unserved"][1],
                write("cancel", "cancel", "POST")
            ]),
        ),
    ] {
        let mut changed = contract.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert!(check(changed).is_err(), "{path}");
    }
}
