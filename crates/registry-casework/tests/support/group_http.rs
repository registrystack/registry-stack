// SPDX-License-Identifier: Apache-2.0
//! The owner, including at the existing v1 endpoints, must never accept a
//! decision with incomplete evidence or an unconfigured membership reader.
use super::*;

#[tokio::test]
async fn a_group_policy_has_no_plain_or_unverified_approval_path() {
    let idp = MockIdp::start().await;
    let mut project = policies(&idp.issuer());
    let source = project.compile_policy("fire_safety").unwrap().binding();
    let approval = project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "street_event")
        .unwrap();
    approval.answer_roles = serde_json::from_value(json!({
        "plots":{"policy":source,"procedure":"inspect","step":"look","cardinality":"each",
                 "relationship":"plots","maximumItems":2,"outcomes":["found"]}
    }))
    .unwrap();
    let binding = project.compile_policy("street_event").unwrap().binding();
    let (app, _, _, _, _, _, db) = app_with_project(&idp, project).await;
    let mut request = independent_request(&idp);
    request.policy = binding.clone().into();
    let plain = json!({"request":request,"workId":Uuid::new_v4()});
    let display = plain["request"]["context"]["snapshot"].clone();
    assert!(
        post(&app, &idp, REVIEW_REQUESTS_PATH, "plain", &json!(request))
            .await
            .status()
            .is_client_error()
    );
    assert!(post(&app, &idp, WORK, "plain-work", &plain)
        .await
        .status()
        .is_client_error());
    let mut envelope = plain;
    envelope["request"]["context"]["snapshot"] = json!({
        "display":display,"decisionPolicy":binding,
        "work":{"type":"decision","answers":{"plots":{"relationship":"plots","entries":[{
            "item":{"key":Uuid::new_v4(),"version":1},
            "proof":{"workId":Uuid::new_v4(),"round":1,"requestId":Uuid::new_v4(),
                     "resultId":Uuid::new_v4(),"submissionDigest":ContentDigest::for_bytes(b"asserted")}
        }]}}}
    });
    let refused = post(&app, &idp, WORK, "no-reader", &envelope).await;
    assert!(!refused.status().is_success());
    let counts = db.query_one("SELECT (SELECT count(*) FROM casework_review_requests), (SELECT count(*) FROM casework_review_group_work)",&[]).await.unwrap();
    assert_eq!(counts.get::<_, i64>(0), 0);
    assert_eq!(counts.get::<_, i64>(1), 0);
}

#[tokio::test]
async fn a_group_waits_while_the_register_refuses_the_sign_in_of_casework() {
    let idp = MockIdp::start().await;
    let mut project = policies(&idp.issuer());
    let source = project.compile_policy("fire_safety").unwrap().binding();
    project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "street_event")
        .unwrap()
        .answer_roles = serde_json::from_value(json!({
        "plots":{"policy":source,"procedure":"inspect","step":"look","cardinality":"each",
                 "relationship":"plots","maximumItems":2,"outcomes":["found"]}
    }))
    .unwrap();
    let decision = project.compile_policy("street_event").unwrap().binding();
    let (_, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let (register, reader) = super::formal_return_http::Record::start().await;
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        authenticator: Arc::new(
            CaseworkAuthenticator::new(&project, vec![issuer_verifier("main", &idp, false)])
                .unwrap(),
        ),
        service: service.with_group_sources(BTreeMap::from([("street_event".into(), reader)])),
        project: Arc::new(project),
    });

    // One filing with two plots, and one question about each plot.
    let mut first = independent_work(&idp, None);
    first.request.policy = source.into();
    first.request.work = Some(ReviewWork {
        procedure: "inspect".into(),
        step: "look".into(),
        round: 1,
    });
    first.request.first_submitted_at =
        Some(chrono::DateTime::from_timestamp(1_750_000_000, 0).unwrap());
    first.request.context = ReviewContext::Submitted {
        snapshot: json!({"display":{"venue":"East Hall","day":"2027-05-04","category":"open"}}),
    };
    register.file(&mut first, 1, 0, "person-canary");
    register.body.lock().unwrap()["data"]["domainData"]
        .as_object_mut()
        .unwrap()
        .remove("replacesRevision");
    let plots = vec![Uuid::from_u128(1), Uuid::from_u128(2)];
    *register.plots.lock().unwrap() = plots.clone();
    let works = plots
        .iter()
        .map(|plot| {
            let mut work = first.clone();
            work.work_id = Uuid::new_v4();
            work.request.context = ReviewContext::Submitted {
                snapshot: json!({
                    "display":{"venue":"East Hall","day":"2027-05-04"},
                    "decisionPolicy":decision,
                    "work":{"type":"answer","role":"plots","item":{"key":plot,"version":1}}
                }),
            };
            (plot.to_string(), json!(work))
        })
        .collect::<Vec<_>>();
    let counts = || async {
        let row = db.query_one("SELECT (SELECT count(*) FROM casework_review_requests), (SELECT count(*) FROM casework_review_group_work)",&[]).await.unwrap();
        (row.get::<_, i64>(0), row.get::<_, i64>(1))
    };

    register.refusing.store(true, Ordering::SeqCst);
    let logs = InboxLogs::default();
    async {
        for _ in 0..3 {
            for (key, work) in &works {
                let waiting = post(&app, &idp, WORK, key, work).await;
                assert_eq!(waiting.status(), StatusCode::SERVICE_UNAVAILABLE);
                let problem: Value =
                    serde_json::from_slice(&to_bytes(waiting.into_body(), 8192).await.unwrap())
                        .unwrap();
                assert_eq!(problem["code"], "source.unavailable");
            }
        }
    }
    .with_subscriber(logs.subscriber())
    .await;
    assert_eq!(counts().await, (0, 0));
    // The operator reads the cause once, not with every attempt.
    let warnings = logs
        .entries()
        .into_iter()
        .filter(|entry| entry["fields"]["status"] == 401)
        .collect::<Vec<_>>();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0]["level"], "WARN");
    assert_eq!(warnings[0]["fields"]["source"], "events");
    assert_eq!(
        warnings[0]["fields"]["problem_code"],
        "authentication.refused"
    );
    let output = json!(logs.entries()).to_string();
    for canary in [
        "person-canary",
        "register-detail-canary",
        "East Hall",
        first.request.subject.id.as_str(),
        "initiator",
    ] {
        assert!(!output.contains(canary), "{canary}");
    }

    register.refusing.store(false, Ordering::SeqCst);
    for expected in [StatusCode::CREATED, StatusCode::OK] {
        for (key, work) in &works {
            assert_eq!(post(&app, &idp, WORK, key, work).await.status(), expected);
        }
        assert_eq!(counts().await, (2, 2), "one review for each plot");
    }
}
