// SPDX-License-Identifier: Apache-2.0
use axum::{
    extract::State,
    http::{Method, StatusCode},
    response::IntoResponse,
    Router,
};
use registry_breg_client::{
    BRegIdempotencyKey, BRegProposalMessageOutcome, BRegProposalMessageTarget, BRegProtocolFailure,
    BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError,
};
use serde::Deserialize;
use serde_json::Value;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fixtures {
    id: String,
    metadata: Value,
    held_proposal: String,
    held_review: String,
    cases: Vec<Case>,
}

#[derive(Clone, Deserialize)]
struct Case {
    name: String,
    status: u16,
    body: String,
    route: Option<String>,
    #[serde(rename = "headerFault")]
    header_fault: Option<String>,
    #[serde(default)]
    accept: bool,
}

#[tokio::test]
async fn proposal_get_projects_shared_raw_successes() {
    check_fixtures(|case| case.name == "additive").await;
}

#[tokio::test]
async fn proposal_get_refuses_malformed_successes() {
    check_fixtures(|case| {
        case.status == 200
            && case.name != "additive"
            && case.route.as_deref().is_none_or(|route| route == "get")
    })
    .await;
}

#[tokio::test]
async fn proposal_get_classifies_shared_raw_problems() {
    check_fixtures(|case| case.status >= 400).await;
}

#[tokio::test]
async fn proposal_get_refuses_unexpected_success_status() {
    check_fixtures(|case| case.status == 201).await;
}

#[tokio::test]
async fn proposal_thread_page_checks_shared_responses() {
    check_fixtures(|case| case.status == 200 && case.route.as_deref() == Some("page")).await;
}

#[tokio::test]
async fn proposal_review_context_checks_shared_responses() {
    check_fixtures(|case| case.route.as_deref() == Some("context")).await;
}

#[tokio::test]
async fn reviewer_message_receipt_preserves_shared_pins() {
    check_fixtures(|case| case.status == 200 && case.route.as_deref() == Some("send")).await;
}

#[tokio::test]
async fn current_proposal_list_requires_the_served_turn() {
    check_fixtures(|case| case.route.as_deref() == Some("list")).await;
}

#[tokio::test]
async fn promoted_proposal_get_requires_the_served_turn() {
    check_fixtures(|case| case.route.as_deref() == Some("promoted")).await;
}

#[tokio::test]
async fn review_mark_read_projects_command_replies() {
    check_fixtures(|case| case.status == 200 && case.route.as_deref() == Some("reviewMark")).await;
}

#[tokio::test]
async fn only_mark_read_accepts_valid_bodyless_success() {
    // The binding fixtures also send illegal Content-Length on a 204.
    // Hyper's serving transport strips that header for empty Axum replies.
    check_fixtures(|case| case.status == 204 && case.header_fault.as_deref() != Some("framing"))
        .await;
}

#[tokio::test]
async fn other_current_routes_check_their_projections() {
    check_fixtures(|case| {
        case.status == 200 && matches!(case.route.as_deref(), Some("mark" | "batch"))
    })
    .await;
}

#[tokio::test]
async fn scalar_review_context_and_status_check_route_and_profile() {
    check_fixtures(|case| {
        matches!(
            case.route.as_deref(),
            Some("promotedContext" | "status" | "promotedStatus")
        )
    })
    .await;
}

async fn check_fixtures(includes: fn(&Case) -> bool) {
    let fixtures: Fixtures =
        serde_json::from_str(include_str!("fixtures/proposal-response-tolerance.json")).unwrap();
    for case in fixtures.cases.iter().filter(|case| includes(case)) {
        let router = Router::new()
            .fallback(
                |State((fixtures, case, promoted)): State<(Fixtures, Case, Arc<AtomicBool>)>,
                 method: Method,
                 uri: axum::http::Uri| async move {
                    let (status, media_type, body) = if uri.path() == "/v1/registry" {
                        (200, "application/json", fixtures.metadata.to_string())
                    } else if (case.route.as_deref() == Some("promoted")
                        && !promoted.swap(true, Ordering::SeqCst))
                        || (case.route.as_deref() == Some("page")
                            && !uri.path().ends_with("/messages"))
                        || (case.route.as_deref() == Some("mark") && method == Method::GET)
                        || (matches!(
                            case.route.as_deref(),
                            Some("promotedContext" | "promotedStatus")
                        ) && uri.path().ends_with(fixtures.id.as_str()))
                    {
                        (200, "application/json", fixtures.held_proposal)
                    } else if matches!(case.route.as_deref(), Some("send" | "reviewMark"))
                        && method == Method::GET
                    {
                        (200, "application/json", fixtures.held_review)
                    } else {
                        let media_type = if case.status < 300 {
                            "application/json"
                        } else {
                            "application/problem+json"
                        };
                        (case.status, media_type, case.body)
                    };
                    let mut reply = (StatusCode::from_u16(status).unwrap(), body).into_response();
                    let headers = reply.headers_mut();
                    use axum::http::{header, HeaderValue};
                    let fault = if status == 204 {
                        case.header_fault.as_deref()
                    } else {
                        None
                    };
                    if status == 204 && fault != Some("media") {
                        headers.remove(header::CONTENT_TYPE);
                    } else {
                        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
                    }
                    let trace = if fault == Some("trace") {
                        "invalid"
                    } else {
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                    };
                    headers.insert("traceparent", HeaderValue::from_static(trace));
                    if fault != Some("cache") {
                        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    }
                    headers.insert(
                        header::VARY,
                        HeaderValue::from_static("authorization, accept"),
                    );
                    reply
                },
            )
            .with_state((
                fixtures.clone(),
                case.clone(),
                Arc::new(AtomicBool::new(false)),
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
            format!("http://{addr}/").parse().unwrap(),
        ))
        .unwrap();
        let metadata = client
            .registry_contract(Some("reader"))
            .await
            .unwrap()
            .value;
        let result = match case.route.as_deref() {
            Some("list") => {
                let binding = metadata.select_proposals("reader").unwrap();
                client
                    .list_proposals(&binding, &Default::default())
                    .await
                    .map(|complete| serde_json::to_value(complete.value).unwrap())
            }
            Some("promoted") => {
                let binding = metadata.select_proposal_get("reader").unwrap();
                let held = client
                    .get_proposal(&binding, &fixtures.id)
                    .await
                    .unwrap()
                    .value;
                client
                    .read_proposal(&held)
                    .await
                    .map(|complete| serde_json::to_value(complete.value).unwrap())
            }
            Some("page") => {
                let binding = metadata.select_proposal_get("reader").unwrap();
                let held = client
                    .get_proposal(&binding, &fixtures.id)
                    .await
                    .unwrap()
                    .value;
                client
                    .list_proposal_messages(BRegProposalMessageTarget::Proposal(&held), None, 2)
                    .await
                    .map(|complete| serde_json::to_value(complete.value).unwrap())
            }
            Some("mark") => {
                let binding = metadata.select_proposal_get("reader").unwrap();
                let held = client
                    .get_proposal(&binding, &fixtures.id)
                    .await
                    .unwrap()
                    .value;
                client
                    .mark_proposal_messages_read(
                        BRegProposalMessageTarget::Proposal(&held),
                        "00000000-0000-4000-8000-000000000002",
                    )
                    .await
                    .map(|complete| {
                        assert_eq!(
                            complete.metadata.trace_id().as_str(),
                            "4bf92f3577b34da6a3ce929d0e0e4736"
                        );
                        match complete.value {
                            BRegProposalMessageOutcome::Proposal(document) => {
                                serde_json::to_value(document).unwrap()
                            }
                            _ => Value::Null,
                        }
                    })
            }
            Some("batch") => {
                let binding = metadata
                    .select_proposal_review_context("reader", "correct")
                    .unwrap();
                client
                    .read_proposal_review_context_batch(&binding, &[&fixtures.id])
                    .await
                    .map(|complete| serde_json::to_value(complete.value).unwrap())
            }
            Some("promotedContext" | "promotedStatus") => {
                let binding = metadata.select_proposal_get("reader").unwrap();
                let held = client
                    .get_proposal(&binding, &fixtures.id)
                    .await
                    .unwrap()
                    .value;
                let result = if case.route.as_deref() == Some("promotedContext") {
                    client.read_proposal_review_context(&held).await
                } else {
                    client.read_proposal_review_status(&held).await
                };
                result.map(|complete| serde_json::to_value(complete.value).unwrap())
            }
            Some("status") => {
                let binding = metadata
                    .select_proposal_review_status("reader", "correct")
                    .unwrap();
                client
                    .read_proposal_review_by_id(&binding, &fixtures.id)
                    .await
                    .map(|complete| serde_json::to_value(complete.value).unwrap())
            }
            Some("context" | "send" | "reviewMark") => {
                let binding = metadata
                    .select_proposal_review_context("reader", "correct")
                    .unwrap();
                let document = client
                    .read_proposal_review_by_id(&binding, &fixtures.id)
                    .await;
                if case.route.as_deref() == Some("reviewMark") {
                    let held = document.unwrap().value;
                    client
                        .mark_proposal_messages_read(
                            BRegProposalMessageTarget::Review {
                                binding: &binding,
                                document: &held,
                            },
                            "00000000-0000-4000-8000-000000000002",
                        )
                        .await
                        .map(|complete| {
                            assert_eq!(
                                complete.metadata.trace_id().as_str(),
                                "4bf92f3577b34da6a3ce929d0e0e4736"
                            );
                            match complete.value {
                                BRegProposalMessageOutcome::Proposal(document) => {
                                    serde_json::to_value(document).unwrap()
                                }
                                BRegProposalMessageOutcome::Review(document) => {
                                    serde_json::to_value(document).unwrap()
                                }
                                BRegProposalMessageOutcome::Thread(thread) => {
                                    serde_json::to_value(thread).unwrap()
                                }
                                _ => Value::Null,
                            }
                        })
                } else if case.route.as_deref() == Some("send") {
                    let held = document.unwrap().value;
                    client
                        .send_proposal_message(
                            BRegProposalMessageTarget::Review {
                                binding: &binding,
                                document: &held,
                            },
                            "Synthetic reply",
                            &BRegIdempotencyKey::parse("response-fixture").unwrap(),
                        )
                        .await
                        .map(|complete| match complete.value {
                            BRegProposalMessageOutcome::Review(document) => {
                                serde_json::to_value(document).unwrap()
                            }
                            BRegProposalMessageOutcome::Proposal(document) => {
                                serde_json::to_value(document).unwrap()
                            }
                            BRegProposalMessageOutcome::Thread(thread) => {
                                serde_json::to_value(thread).unwrap()
                            }
                            _ => Value::Null,
                        })
                } else {
                    document.map(|complete| serde_json::to_value(complete.value).unwrap())
                }
            }
            _ => {
                let binding = metadata.select_proposal_get("reader").unwrap();
                client
                    .get_proposal(&binding, &fixtures.id)
                    .await
                    .map(|complete| serde_json::to_value(complete.value).unwrap())
            }
        };
        server.abort();
        match case.name.as_str() {
            "additive" => {
                let proposal = result.unwrap();
                assert!(proposal.get("futureMember").is_none());
                assert!(proposal["links"].get("future-relation").is_none());
                assert!(proposal["links"]["self"].get("futureMember").is_none());
                let entry = &proposal["additionalForms"]["extra"]["items"][0];
                assert_eq!(entry["input"]["futureMember"], "Declared input");
                assert!(entry.get("futureMember").is_none());
                assert!(proposal["messages"]["items"][0]
                    .get("futureMember")
                    .is_none());
            }
            "validCitedForm" => {
                let document = result.unwrap();
                let entry = &document["context"]["asks"][0]["answer"]["formEntries"][0];
                assert_eq!(entry["input"]["futureMember"], "Declared input");
                assert!(entry.get("futureMember").is_none());
            }
            "emptyPageLinks" => assert_eq!(result.unwrap()["links"], serde_json::json!({})),
            "additivePage" => {
                let document = result.unwrap();
                assert!(document["links"].get("future").is_none());
                assert!(document["items"][0].get("futureMember").is_none());
            }
            "listCurrentTurn" | "promotedCurrentTurn" => {
                let document = result.unwrap();
                let proposal = if case.route.as_deref() == Some("list") {
                    &document["items"][0]
                } else {
                    &document
                };
                assert_eq!(proposal["turn"], "official");
                assert!(proposal.get("futureMember").is_none());
            }
            "contextKeepsForms" | "promotedContextKeepsForms" => {
                assert_eq!(
                    result.unwrap()["context"]["additionalForms"]["extra"],
                    "extra"
                );
            }
            "batchReaderOfficial" | "batchReaderParty" | "batchReaderLegacy" => {
                let value = result.unwrap();
                let thread = &value[0]["context"]["messages"];
                assert_eq!(thread["unread"], 1);
                match case.name.as_str() {
                    "batchReaderOfficial" => assert_eq!(thread["readerSide"], "official"),
                    "batchReaderParty" => assert_eq!(thread["readerSide"], "party"),
                    _ => assert!(thread.get("readerSide").is_none()),
                }
            }
            "contextForms8" | "batchForms8" | "messageForms8" => {
                let value = result.unwrap();
                let document = if case.route.as_deref() == Some("batch") {
                    &value[0]
                } else {
                    &value
                };
                let forms = document["context"]["additionalForms"].as_object().unwrap();
                assert_eq!(forms.len(), 8);
                assert_eq!(forms["form-8"], "form-8");
            }
            "threadUnavailablePair" | "pageThreadUnavailablePair" => {
                let value = result.unwrap();
                assert_eq!(
                    value["links"]["message"]["availability"],
                    serde_json::json!({"available":false,"observedRevision":3,"reason":"limit-reached","recovery":"receipt-only"}),
                );
            }
            "reviewReplyWithBrokenOuterThread" => {
                let value = result.unwrap();
                assert!(value["context"]["messages"].is_object());
                assert!(value.get("count").is_none());
            }
            "reviewSendIdOnlyPolicy" => {
                assert_eq!(
                    result.unwrap()["policy"],
                    serde_json::json!({"id":"case-review"})
                );
            }
            "reviewSendPinnedPolicy" => {
                assert_eq!(
                    result.unwrap()["policy"],
                    serde_json::from_str::<Value>(&case.body).unwrap()["policy"]
                );
            }
            "proposalReplyWithUnusedCounts" => {
                let value = result.unwrap();
                assert_eq!(value["state"], "submitted");
                assert!(value.get("count").is_none());
                assert!(value.get("unread").is_none());
            }
            "reviewMarkReviewReply" => assert!(result.unwrap().get("context").is_some()),
            "reviewMarkProposalReply" => assert!(result.unwrap().get("state").is_some()),
            "reviewMarkThreadReply" => assert!(result.unwrap().get("count").is_some()),
            "proposalMarkNoContent" | "reviewMarkNoContent" => assert!(result.unwrap().is_null()),
            _ if case.status == 204 => {
                let error = result.expect_err(&case.name);
                let expected = match case.header_fault.as_deref() {
                    Some("trace") => BRegProtocolFailure::TraceContext,
                    Some("cache") => BRegProtocolFailure::CachePolicy,
                    Some("media") => BRegProtocolFailure::MediaType,
                    _ => BRegProtocolFailure::Status,
                };
                assert!(
                    matches!(error, BaseRegistryClientError::Protocol { status: 204, failure, .. } if failure == expected),
                    "{}: {error:?}",
                    case.name
                );
                assert_eq!(
                    error.trace_id().map(|trace| trace.as_str()),
                    (expected != BRegProtocolFailure::TraceContext)
                        .then_some("4bf92f3577b34da6a3ce929d0e0e4736"),
                );
            }
            _ if case.status == 201 => {
                let error = result.expect_err(&case.name);
                assert!(
                    matches!(
                        error,
                        BaseRegistryClientError::Protocol {
                            status: 201,
                            failure: BRegProtocolFailure::Status,
                            ..
                        }
                    ),
                    "{}: {error:?}",
                    case.name
                );
                assert_eq!(
                    error.trace_id().unwrap().as_str(),
                    "4bf92f3577b34da6a3ce929d0e0e4736"
                );
            }
            _ if !case.accept
                && matches!(
                    case.route.as_deref(),
                    Some("context" | "batch" | "promotedContext" | "status" | "promotedStatus")
                ) =>
            {
                let error = result.expect_err(&case.name);
                assert!(
                    matches!(error, BaseRegistryClientError::InvalidRequest { .. }),
                    "{}: {error:?}",
                    case.name
                );
                assert!(!error.is_outcome_unknown());
            }
            _ if case.accept && case.status == 200 => {
                result.unwrap_or_else(|error| panic!("{}: {error}", case.name));
            }
            _ if case.status == 200 => {
                let error = result.expect_err(&case.name);
                assert!(
                    matches!(
                        &error,
                        BaseRegistryClientError::Protocol {
                            status: 200,
                            failure: BRegProtocolFailure::Body,
                            ..
                        }
                    ),
                    "{}: {error:?}",
                    case.name
                );
                assert!(error.is_outcome_unknown());
                assert_eq!(
                    error.trace_id().unwrap().as_str(),
                    "4bf92f3577b34da6a3ce929d0e0e4736"
                );
            }
            name if name.starts_with("threadProblem") => {
                let error = result.expect_err(name);
                assert_eq!(error.status(), Some(400), "{name}");
                assert_eq!(
                    error.trace_id().unwrap().as_str(),
                    "4bf92f3577b34da6a3ce929d0e0e4736",
                    "{name}",
                );
                if case.accept {
                    let fixture: Value = serde_json::from_str(&case.body).unwrap();
                    assert_eq!(error.kind(), "problem", "{name}");
                    assert_eq!(error.problem_code_str(), fixture["code"].as_str(), "{name}");
                    assert_eq!(
                        error.field_path().map(|path| path.as_str()),
                        fixture["fieldPath"].as_str(),
                        "{name}",
                    );
                } else {
                    assert!(
                        matches!(
                            error,
                            BaseRegistryClientError::Protocol {
                                failure: BRegProtocolFailure::Problem,
                                ..
                            }
                        ),
                        "{name}: {error:?}"
                    );
                    assert!(error.field_path().is_none());
                }
            }
            "unknown"
            | "unknownServerError"
            | "futureSuffixRefused"
            | "futureSuffixServerError" => {
                let fixture: Value = serde_json::from_str(&case.body).unwrap();
                let code = fixture["code"].as_str().unwrap();
                let type_uri = fixture["type"].as_str().unwrap();
                let error = result.unwrap_err();
                assert_eq!(error.kind(), "problem");
                assert_eq!(error.problem_code_str(), Some(code));
                assert_eq!(error.problem_type(), Some(type_uri));
                assert_eq!(error.status(), Some(case.status));
                assert_eq!(
                    error.trace_id().unwrap().as_str(),
                    "4bf92f3577b34da6a3ce929d0e0e4736"
                );
                assert_eq!(error.is_outcome_unknown(), case.status >= 500);
                let formatted = format!("{error} {error:?}");
                for value in [code, "https://", "Synthetic", "Reworded"] {
                    assert!(!formatted.contains(value));
                }
            }
            "legacyPlanRefusal" => {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), "problem");
                assert_eq!(error.status(), Some(400));
                assert_eq!(error.problem_code_str(), None);
                assert_eq!(error.problem_type(), None);
                assert!(!error.is_outcome_unknown());
                assert!(!format!("{error} {error:?}").contains("request.plan_refused"));
            }
            "rewordedKnown" => {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), "not-found");
                assert_eq!(error.status(), Some(404));
                assert!(!error.is_outcome_unknown());
            }
            "badCode"
            | "duplicateProblem"
            | "contradictoryKnown"
            | "mismatchedType"
            | "overlongCode"
            | "futureFirstDigit"
            | "futureSecondDigit"
            | "futureLeadingHyphen" => assert!(
                matches!(
                    result,
                    Err(BaseRegistryClientError::Protocol {
                        failure: BRegProtocolFailure::Problem,
                        ..
                    })
                ),
                "{}",
                case.name
            ),
            unknown => panic!("missing assertions for {unknown}"),
        }
    }
}
