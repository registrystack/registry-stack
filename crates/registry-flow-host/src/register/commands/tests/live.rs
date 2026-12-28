// SPDX-License-Identifier: Apache-2.0
//! Driven over stdin by the disposable rstack dev harness. No credentials in
//! argv, environment, traces, or fixtures. The helper supplies no authority
//! facts. Resolve both grants and the submitted context from BReg itself.
use super::*;
use registry_breg_client::{BRegIdempotencyKey, BRegProposalState};
use registry_platform_httputil::{client::StaticToken, PeerPolicy};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    origin: String,
    clerk: String,
    observer: String,
    id: String,
    ready: String,
}

impl Fixture {
    fn client(&self, token: &str) -> BaseRegistryClient {
        let origin = url::Url::parse(&self.origin).unwrap();
        assert_eq!(origin.scheme(), "http");
        assert_eq!(origin.host_str(), Some("127.0.0.1"));
        assert!(
            origin.port().is_some()
                && origin.path() == "/"
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.query().is_none()
                && origin.fragment().is_none()
        );
        let token = StaticToken::new(token).unwrap();
        BaseRegistryClient::new(
            BaseRegistryClientConfig::new(origin.clone(), PeerPolicy::AcceptDevelopmentPeer)
                .with_token_provider(Arc::new(token))
                .with_maximum_mutation_retries(0),
        )
        .unwrap()
    }
}

fn observer(
    meta: &BRegMetadata,
    item: &BRegProposal,
    fixture: &Fixture,
    profile: &str,
    wait: Wait,
) -> Commands {
    let source = "breg.records";
    let action = item.action_id();
    let config: Config = serde_json::from_value(json!({
        "source":meta.registry_identifier(),"registryRevision":meta.registry_revision(),
        "action":action,"definitionRevision":item.action_revision(),
        "version":"R2","operation":"wait","maximumBytes":65536
    }))
    .unwrap();
    let handle = json!({
        "proposalId":{"type":"reference","basis":"confirmed","resource":{"kind":"proposal","source":source,"name":action}},
        "revision":{"type":"integer","minimum":1,"maximum":9007199254740991i64,"basis":"confirmed"},
        "submissionVersion":{"type":"integer","minimum":1,"maximum":4294967295u32,"basis":"confirmed"}
    });
    let settings = json!({"action":action,"version":"R2"});
    let mut op = json!({
        "activity":"await-proposal","recipient":"registry","purpose":"filing","settings":settings,
        "inputs":handle,"origins":{},"outputs":handle,"wait":wait,
        "correlates":{"proposalId":"proposalId","submissionVersion":"submissionVersion"},
        "recovery":{"method":"read","protection":"none","maximumAttempts":1,"retryDelaySeconds":5,
                     "windowSeconds":3600,"evidenceSeconds":3600}
    });
    op["outputs"]["status"] =
        json!({"type":"code","basis":"confirmed","codes":wait.statuses().collect::<Vec<_>>()});
    for field in HANDLE {
        op["origins"][field] = json!({"provider":source,"operation":"prior","settings":settings,"group":"handle","field":field});
    }
    let export = serde_json::from_value(op).unwrap();
    check_contract(&config, &export, source).unwrap();
    Commands {
        config,
        process: "filing".into(),
        step: "wait".into(),
        operation: "breg.records.wait".into(),
        export,
        binding: Binding {
            destination: source.into(),
            audience: "urn:example:licences".into(),
            role: "staff".into(),
            kind: registry_flow::Kind::Read,
            owner_expiry: false,
            maximum_attempts: 1,
            retry_delay_seconds: 5,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 3600,
            receipt_seconds: 3600,
            business_uniqueness: false,
        },
        profile: profile.into(),
        client: fixture.client(if profile == "clerk" {
            &fixture.clerk
        } else {
            &fixture.observer
        }),
        token: Arc::new(
            StaticToken::new(if profile == "clerk" {
                fixture.clerk.clone()
            } else {
                fixture.observer.clone()
            })
            .unwrap(),
        ),
        producer: Some(Producer {
            step: "filing".into(),
            operation: "breg.records.prior".into(),
            group: "handle".into(),
            read: true,
            fields: HANDLE.into_iter().map(|k| (k.into(), k.into())).collect(),
        }),
    }
}

fn invocation(owner: &Commands, item: &BRegProposal) -> Invocation {
    let output = json!({"proposalId":item.id(),"revision":item.revision(),"submissionVersion":item.submission_version()});
    let binding_revision = ContentDigest::for_bytes(b"binding").as_str().to_owned();
    Invocation {
        run: Uuid::new_v4(),
        step: owner.step.clone(),
        operation: owner.operation.clone(),
        operation_key: Uuid::new_v4().to_string(),
        destination: owner.binding.destination.clone(),
        audience: owner.binding.audience.clone(),
        service_role: owner.binding.role.clone(),
        binding_revision: binding_revision.clone(),
        deadline_seconds: None,
        call: json!({"operation":owner.operation,"step":owner.step,"action":item.action_id(),"version":"R2","values":output}),
        protected: json!({"process":owner.process,"roles":{"handle":"filing.proposalId"},
            "steps":{"filing":{"operation":"breg.records.prior","bindingRevision":binding_revision,
            "output":output,"operationKey":"read",
            "evidence":{"source":owner.config.source,"action":item.action_id(),"actionRevision":item.action_revision(),
                "proposalId":item.id(),"revision":item.revision(),"submissionVersion":item.submission_version(),
                "projectionDigest":digest(&output).unwrap(),"effectDigest":item.effect_digest()}}}}),
    }
}

#[tokio::test]
#[ignore = "requires a disposable conditional-documents registry with separate read-only grant"]
async fn observe_late_application() {
    let fixture: Fixture = serde_json::from_reader(std::io::stdin().lock()).unwrap();
    let actor = fixture.client(&fixture.clerk);
    let viewer = fixture.client(&fixture.observer);
    let meta = viewer
        .registry_contract(Some("observer"))
        .await
        .unwrap()
        .value;
    let get = meta.select_proposal_get("observer").unwrap();
    let submitted = viewer.get_proposal(&get, &fixture.id).await.unwrap().value;
    assert_eq!(submitted.state(), BRegProposalState::Submitted);
    assert!(submitted.link("apply").is_none());
    let owner = observer(
        &meta,
        &submitted,
        &fixture,
        "observer",
        Wait {
            until: Until::Settlement,
            ..selection()
        },
    );
    let req = invocation(&owner, &submitted);
    owner.preflight().await.unwrap();
    assert!(owner.permits(&req).await);
    assert!(matches!(
        owner.observe(&req, Mode::Dispatch, None).await,
        Observation::Pending
    ));
    assert!(matches!(
        owner.observe(&req, Mode::Lookup, None).await,
        Observation::Pending
    ));
    assert!(matches!(
        owner.observe(&req, Mode::Close, None).await,
        Observation::NotDispatched
    ));
    for field in [
        "source",
        "action",
        "actionRevision",
        "proposalId",
        "revision",
        "submissionVersion",
        "projectionDigest",
        "effectDigest",
    ] {
        let mut bad = req.clone();
        bad.protected["steps"]["filing"]["evidence"][field] = Value::Null;
        assert!(owner.check(&bad).is_err(), "{field}");
    }
    let mut bad = req.clone();
    bad.protected["roles"]["handle"] = json!("other.proposalId");
    assert!(owner.check(&bad).is_err());
    let mut bad = req.clone();
    bad.binding_revision = "replacement".into();
    assert!(owner.check(&bad).is_err());

    let active = actor.registry_contract(Some("clerk")).await.unwrap().value;
    let filer = active.select_proposal_get("clerk").unwrap();
    let before = actor.get_proposal(&filer, &fixture.id).await.unwrap().value;
    assert_eq!(before.revision(), submitted.revision());
    let mut clerk = observer(&active, &before, &fixture, "clerk", selection());
    let request = invocation(&clerk, &before);
    let Observation::Confirmed { output, .. } = clerk.observe(&request, Mode::Dispatch, None).await
    else {
        panic!("missing manual eligibility")
    };
    assert_eq!(output["status"], "ready-to-apply");
    let key = BRegIdempotencyKey::parse("late-manual").unwrap();
    let body = json!({"submissionVersion":before.submission_version(),"effectDigest":before.effect_digest()});
    assert!(owner
        .client
        .prepare_proposal(&submitted, "apply", body.clone(), &key)
        .is_err());
    let blocked = command(
        observer(&meta, &submitted, &fixture, "observer", selection()),
        Verb::Apply,
    );
    assert!(matches!(blocked.grant(&meta), Err(Error::Denied)));
    let apply = command(
        observer(&active, &before, &fixture, "clerk", selection()),
        Verb::Apply,
    );
    let get = apply.grant(&active).unwrap();
    let mut app_req = invocation(&apply, &before);
    let held = apply.check(&app_req).unwrap();
    apply.preflight().await.unwrap();
    assert!(matches!(
        apply.observe(&app_req, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
    app_req.protected["prepared"] = apply.prepare(&app_req).await.unwrap().unwrap();
    assert!(apply.prepare(&app_req).await.is_err());
    assert!(matches!(
        apply.observe(&app_req, Mode::Lookup, None).await,
        Observation::NoReceipt
    ));
    let mut mismatched = app_req.clone();
    mismatched.operation_key.push('x');
    assert!(!apply.permits(&mismatched).await);
    assert!(matches!(
        apply.observe(&mismatched, Mode::Close, None).await,
        Observation::Invalid
    ));
    native_draft(&fixture, &active, &before).await;
    native_submit(&fixture, &active, &before).await;
    let reviewed = apply
        .review(&app_req, &apply.client, &active, &get, held.as_ref())
        .await
        .unwrap();
    verify_scope(&apply, &app_req, held.as_ref(), &reviewed).await;
    let Observation::Confirmed {
        output, evidence, ..
    } = apply.observe(&app_req, Mode::Dispatch, None).await
    else {
        panic!("missing manual receipt")
    };
    for mode in [Mode::Lookup, Mode::Close] {
        let Observation::Confirmed {
            output: replay,
            evidence: proof,
            ..
        } = apply.observe(&app_req, mode, None).await
        else {
            panic!("missing saved receipt")
        };
        assert!(output == replay && evidence == proof);
    }
    let applied = apply
        .client
        .get_proposal(&get, &fixture.id)
        .await
        .unwrap()
        .value;
    assert_eq!(output["status"], "committed");
    assert_eq!(output.as_object().unwrap().len(), 4);
    assert!(evidence.get("input").is_none());
    assert!(apply
        .review(&app_req, &apply.client, &active, &get, held.as_ref())
        .await
        .is_err());
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(applied.revision(), before.revision() + 1);
    let Observation::Confirmed {
        output, evidence, ..
    } = owner.observe(&req, Mode::Lookup, None).await
    else {
        panic!("missing settled application")
    };
    assert!(
        output
            == json!({"status":"applied","proposalId":submitted.id(),"revision":applied.revision(),
        "submissionVersion":submitted.submission_version()})
    );
    assert!(evidence["applicationId"] == applied.application().unwrap().application_id);
    assert!(evidence["effectDigest"] == submitted.effect_digest().unwrap());
    assert!(evidence["projectionDigest"] == json!(digest(&output).unwrap()));
    clerk.config.definition_revision =
        serde_json::from_value(json!(ContentDigest::for_bytes(b"replacement"))).unwrap();
    assert!(clerk.preflight().await.is_err());
}

fn command(mut owner: Commands, verb: Verb) -> Commands {
    let mut op = serde_json::to_value(&owner.export).unwrap();
    op.as_object_mut().unwrap().remove("wait");
    op.as_object_mut().unwrap().remove("correlates");
    op["activity"] = json!("proposal-operation");
    op["proposal"] = json!({"command":verb});
    op["recovery"]["method"] = json!("lookup");
    op["recovery"]["settlement"] = json!("by-key");
    op["outputs"]["status"]["codes"] = json!(["committed", "refused", "conflict"]);
    for key in HANDLE {
        op["outputs"][key]["on"] = json!(["committed"]);
    }
    if verb == Verb::Start {
        op["inputs"] = json!({
            "applicantName":{"type":"string","basis":"proposed","maximumLength":160},
            "nationalityStatus":{"type":"code","basis":"proposed","codes":["national","foreign"]},
            "jurisdiction":{"type":"string","basis":"proposed","maximumLength":64}});
        op["origins"] = json!({});
        op["proposal"]["inputs"] = json!({"applicantName":"applicantName","nationalityStatus":"nationalityStatus",
            "jurisdiction":"jurisdiction"});
        owner.producer = None;
    }
    if verb == Verb::Edit {
        op["inputs"]["applicantName"] =
            json!({"type":"string","basis":"proposed","maximumLength":160});
        op["proposal"]["inputs"] = json!({"applicantName":"applicantName"});
    }
    if verb == Verb::Message {
        op["inputs"]["text"] = json!({"type":"string","basis":"proposed","maximumUtf8Bytes":2000,"maximumLength":2000});
    }
    owner.export = serde_json::from_value(op).unwrap();
    owner.config.operation = serde_json::from_value(json!(verb)).unwrap();
    owner.step = verb.as_str().into();
    owner.operation = format!("breg.records.{}", verb.as_str());
    owner.binding.kind = registry_flow::Kind::Other;
    check_contract(&owner.config, &owner.export, &owner.binding.destination).unwrap();
    owner
}

/// Check prevention, the original Start receipt, and native draft links.
async fn native_draft(fixture: &Fixture, meta: &BRegMetadata, seed: &BRegProposal) {
    let owner = |verb| command(observer(meta, seed, fixture, "clerk", selection()), verb);
    let start = owner(Verb::Start);
    let mut req = invocation(&start, seed);
    req.protected = json!({"process":start.process,"roles":{},"steps":{}});
    req.call["values"] = json!({"applicantName":"Synthetic local draft","nationalityStatus":"national","jurisdiction":"zone-a"});
    assert!(start.check(&req).unwrap().is_none());
    let get = start.grant(meta).unwrap();
    let mut stopped = req.clone();
    stopped.run = Uuid::new_v4();
    stopped.operation_key = Uuid::new_v4().to_string();
    stopped.call["values"]["applicantName"] = json!("Synthetic stopped draft");
    stopped.protected["prepared"] = start.prepare(&stopped).await.unwrap().unwrap();
    let Observation::Closed { evidence } = start.observe(&stopped, Mode::Close, None).await else {
        panic!("missing key prevention")
    };
    assert!(evidence["prevented"] == true && evidence["key"] == stopped.operation_key);

    req.protected["prepared"] = start.prepare(&req).await.unwrap().unwrap();
    let Observation::Confirmed { output, .. } = start.observe(&req, Mode::Dispatch, None).await
    else {
        panic!("missing start receipt")
    };
    let first = start
        .client
        .get_proposal(&get, output["proposalId"].as_str().unwrap())
        .await
        .unwrap()
        .value;
    let original = req;
    assert_eq!(first.state(), BRegProposalState::Draft);
    assert_eq!(first.revision(), 1);
    assert_eq!(first.submission_version(), 1);
    assert!(first.application().is_none());
    let edit = owner(Verb::Edit);
    let mut req = invocation(&edit, &first);
    req.call["values"]["applicantName"] = json!("Synthetic correction");
    let held = edit.check(&req).unwrap();
    let get = edit.grant(meta).unwrap();
    let reviewed = edit
        .review(&req, &edit.client, meta, &get, held.as_ref())
        .await
        .unwrap();
    let second = reviewed.send(&edit.client).await.unwrap();
    edit.committed(&req, held.as_ref(), Some(first.state()), &second)
        .unwrap();
    assert!(edit
        .review(&req, &edit.client, meta, &get, held.as_ref())
        .await
        .is_err());
    let submit = owner(Verb::Submit);
    let req = invocation(&submit, &second);
    let held = submit.check(&req).unwrap();
    let get = submit.grant(meta).unwrap();
    // A required attachment is absent. The disabled link must refuse locally.
    assert!(submit
        .review(&req, &submit.client, meta, &get, held.as_ref())
        .await
        .is_err());
    let cancel = owner(Verb::Cancel);
    let req = invocation(&cancel, &second);
    let held = cancel.check(&req).unwrap();
    let get = cancel.grant(meta).unwrap();
    let cancelled = cancel
        .review(&req, &cancel.client, meta, &get, held.as_ref())
        .await
        .unwrap()
        .send(&cancel.client)
        .await
        .unwrap();
    cancel
        .committed(&req, held.as_ref(), Some(second.state()), &cancelled)
        .unwrap();
    assert_eq!(cancelled.state(), BRegProposalState::Cancelled);
    // Even after the later edit and cancellation, only the original draft
    // receipt can settle the Start.
    let Observation::Confirmed { output: replay, .. } =
        start.observe(&original, Mode::Lookup, None).await
    else {
        panic!("missing original draft receipt")
    };
    assert!(replay == output);
}

async fn native_submit(fixture: &Fixture, meta: &BRegMetadata, seed: &BRegProposal) {
    let owner = |verb| command(observer(meta, seed, fixture, "clerk", selection()), verb);
    let submit = owner(Verb::Submit);
    let get = submit.grant(meta).unwrap();
    let draft = submit
        .client
        .get_proposal(&get, &fixture.ready)
        .await
        .unwrap()
        .value;
    let req = invocation(&submit, &draft);
    let held = submit.check(&req).unwrap();
    let checked = submit
        .review(&req, &submit.client, meta, &get, held.as_ref())
        .await
        .unwrap();
    let submitted = checked.send(&submit.client).await.unwrap();
    submit
        .committed(&req, held.as_ref(), Some(draft.state()), &submitted)
        .unwrap();
    assert!(submitted.effect_digest().is_some());
    let message = owner(Verb::Message);
    let mut req = invocation(&message, &submitted);
    req.call["values"]["text"] = json!("Synthetic extra message");
    let held = message.check(&req).unwrap();
    let get = message.grant(meta).unwrap();
    let checked = message
        .review(&req, &message.client, meta, &get, held.as_ref())
        .await
        .unwrap();
    let next = checked.send(&message.client).await.unwrap();
    let Observation::Confirmed {
        output, evidence, ..
    } = message
        .committed(&req, held.as_ref(), Some(submitted.state()), &next)
        .unwrap()
    else {
        panic!("missing message receipt")
    };
    assert!(output.get("text").is_none() && evidence.get("text").is_none());
    let cancel = owner(Verb::Cancel);
    let req = invocation(&cancel, &next);
    let held = cancel.check(&req).unwrap();
    let get = cancel.grant(meta).unwrap();
    let closed = cancel
        .review(&req, &cancel.client, meta, &get, held.as_ref())
        .await
        .unwrap()
        .send(&cancel.client)
        .await
        .unwrap();
    cancel
        .committed(&req, held.as_ref(), Some(next.state()), &closed)
        .unwrap();
    let wait = observer(meta, seed, fixture, "clerk", selection());
    let req = invocation(&wait, &submitted);
    let Observation::Confirmed { output, .. } = wait.observe(&req, Mode::Lookup, None).await else {
        panic!("missing cancellation")
    };
    assert_eq!(output["status"], "cancelled");
}

// Negative controls for the sealed envelope only. These values never
// authorize a send and are not an assertion about the caller's identity.
async fn verify_scope(
    owner: &Commands,
    req: &Invocation,
    held: Option<&Handle>,
    checked: &write::Reviewed,
) {
    let (client, caller) = owner.caller().await.unwrap();
    let meta = client
        .registry_contract(Some(&owner.profile))
        .await
        .unwrap()
        .value;
    let get = owner.grant(&meta).unwrap();
    let actor = caller.unwrap();
    let mut request = req.clone();
    request.protected["prepared"] = owner.reserve(&request, held, &actor, checked).unwrap();
    let mut auth = Authority {
        client,
        get,
        meta,
        actor: Some(actor),
    };
    assert!(owner.reservation(&request, held, &auth).is_ok());
    let mut changed = request.clone();
    changed.operation_key.push('x');
    assert!(owner.reservation(&changed, held, &auth).is_err());
    let mut changed = request.clone();
    changed.call["version"] = json!("r2");
    assert!(owner.reservation(&changed, held, &auth).is_err());
    let mut changed = request.clone();
    changed.protected["prepared"]["command"] = json!("substituted");
    assert!(owner.reservation(&changed, held, &auth).is_err());
    auth.actor = Some(ContentDigest::for_bytes(b"another-scope"));
    assert!(owner.reservation(&request, held, &auth).is_err());
}
