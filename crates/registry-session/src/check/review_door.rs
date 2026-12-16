// SPDX-License-Identifier: Apache-2.0

//! Casework's private check for BReg review reads.

use std::sync::LazyLock;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Uri};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use tokio::time::Instant;

use super::{
    clean_path, has_forbidden_call_context_header, healthy, readiness, single_header,
    view_decision, Checker, Decision,
};
use crate::grants::Grants;
use crate::journal::{CallFacts, Journal, Outcome};
use crate::store::{ReviewMatch, SessionKey, Store, StoreError};
use crate::wire::ProblemKind;

/// The prefix Envoy adds to a review check.
pub const REVIEW_CHECK_PREFIX: &str = "/review";
/// The prefix Envoy routes to the fixed BReg source.
pub const SOURCE_PREFIX: &str = "/source/";

static REVIEW_ALLOW_REMOVES: LazyLock<HeaderValue> =
    LazyLock::new(|| super::removal_header_value("cookie"));

enum Read {
    Registry,
    Context,
    Batch,
}

impl Read {
    fn of(path: &str) -> Option<Self> {
        if !clean_path(path) {
            return None;
        }
        let mut segments = path
            .strip_prefix(REVIEW_CHECK_PREFIX)?
            .strip_prefix(SOURCE_PREFIX)?
            .split('/');
        match (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) {
            (Some("v1"), Some("registry"), None, None, None) => Some(Self::Registry),
            (Some("v1"), Some("proposals"), Some("review-context"), None, None) => {
                Some(Self::Batch)
            }
            (Some("v1"), Some("proposals"), Some(id), Some("review-context"), None)
                if !id.is_empty() =>
            {
                Some(Self::Context)
            }
            _ => None,
        }
    }

    fn route(&self) -> &'static str {
        match self {
            Self::Registry => "/v1/registry",
            Self::Context => "/v1/proposals/{id}/review-context",
            Self::Batch => "/v1/proposals/review-context",
        }
    }

    fn permits_query(&self, query: &str, profile: &str) -> bool {
        let (mut selected, mut answers, mut messages, mut ids) = (false, false, false, false);
        for pair in query.split('&') {
            // Only accept key-value parameters. Decode each pair as BReg does
            // so encoded commas in the ids list count toward the same bound.
            if !pair.contains('=') {
                return false;
            }
            let Some((name, value)) = url::form_urlencoded::parse(pair.as_bytes()).next() else {
                return false;
            };
            match (name.as_ref(), value.as_ref(), self) {
                ("accessProfile", value, _) if value == profile && !selected => selected = true,
                ("include", "answers", Self::Context) if !answers => answers = true,
                ("include", "messages", Self::Context) if !messages => messages = true,
                ("ids", value, Self::Batch)
                    if !ids && value.split(',').take(101).count() <= 100 =>
                {
                    ids = true;
                }
                _ => return false,
            }
        }
        selected
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let token = single_header(headers, header::AUTHORIZATION.as_str())
        .ok()??
        .strip_prefix("Bearer ")?;
    (!token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b','))
    .then_some(token)
}

/// Re-check that `bearer` still uniquely names live session `key` and that no
/// party has been chosen on it, preserving ambiguous and expired precedence.
async fn review_session_still_allowed(
    store: &Store,
    bearer: &str,
    key: &SessionKey,
) -> Result<(), (Decision, &'static str)> {
    match store.review_read(bearer).await {
        Ok(ReviewMatch::One(current, live)) if current == *key => match live.acting_for {
            Some(_) => Err((
                Decision::ActingForUnsupported,
                ProblemKind::ActingForUnsupported.suffix(),
            )),
            None => Ok(()),
        },
        Ok(ReviewMatch::Ambiguous) => Err((Decision::Refused, "refused")),
        Ok(_) => Err((Decision::Expired, "expired")),
        Err(StoreError::Unavailable) => Err((Decision::Unavailable, "unavailable")),
    }
}

/// The decision for `audience` after a renewal, from a fresh read of `bearer`
/// through the index: the Casework credential can expire, or a session can
/// end, or a party can be chosen while the source grant is being renewed.
async fn review_decision_after_renewal(
    store: &Store,
    bearer: &str,
    key: &SessionKey,
    audience: &str,
) -> Decision {
    let matched = match store.review_read(bearer).await {
        Ok(matched) => matched,
        Err(StoreError::Unavailable) => return Decision::Unavailable,
    };
    match matched {
        ReviewMatch::One(current, live) if current == *key => {
            let decision = view_decision(store, key, &live, audience).await;
            let allowed = matches!(
                decision,
                Decision::Allow {
                    authorization: Some(_)
                }
            );
            if allowed && live.acting_for.is_some() {
                Decision::ActingForUnsupported
            } else {
                decision
            }
        }
        ReviewMatch::Ambiguous => Decision::Refused,
        _ => Decision::Expired,
    }
}

impl<G: Grants> Checker<G> {
    async fn decide_review(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> Decision {
        if has_forbidden_call_context_header(headers) {
            return Decision::Refused;
        }
        let deadline = Instant::now() + self.inner.config.check_timeout();
        let Some(bearer) = bearer(headers) else {
            return Decision::Refused;
        };
        let store = &self.inner.store;
        let matched = store.review_read(bearer).await;
        if matches!(matched, Ok(ReviewMatch::Missing)) {
            return Decision::Expired;
        }
        let config = &self.inner.config;
        let Some((casework, reads)) = config.source_reads() else {
            return Decision::Refused;
        };
        let Some(source) = config.review_source(reads) else {
            return Decision::Unavailable;
        };
        let path = Read::of(uri.path());
        let is_read = matches!(*method, Method::GET | Method::HEAD);
        let facts = CallFacts::source_swap()
            .module(source.id.as_str(), source.product.map(|kind| kind.as_str()))
            .route(path.as_ref().map_or("/", Read::route))
            .method_class(is_read);
        let Some(journal) = &self.inner.journal else {
            tracing::error!("the review check has no audit journal");
            return Decision::Unavailable;
        };
        let matched = match matched {
            Ok(matched) => matched,
            Err(StoreError::Unavailable) => {
                return audited_review(journal, None, None, facts, Decision::Unavailable).await;
            }
        };
        let ReviewMatch::One(key, live) = matched else {
            return audited_review(journal, None, None, facts, Decision::Refused).await;
        };
        let (_, person) = match self.caller_pseudonym(&live) {
            Ok(known) => known,
            Err(decision) => {
                return audited_review(journal, Some(&live.kind), None, facts, decision).await;
            }
        };
        let profile = reads
            .source_profiles
            .iter()
            .find(|(kind, _)| kind.as_str() == live.kind)
            .map(|(_, profile)| profile.as_str());
        let allowed = is_read
            && casework.admits(&live.kind)
            && path
                .zip(uri.query())
                .zip(profile)
                .is_some_and(|((path, query), profile)| path.permits_query(query, profile));
        let decision = if !allowed {
            Decision::Refused
        } else if live.acting_for.is_some() {
            Decision::ActingForUnsupported
        } else {
            if !journal.ready().await {
                tracing::error!("the review check's audit journal is unavailable");
                return Decision::Unavailable;
            }
            let Some(audience) = config.audience_of(&reads.source_audience) else {
                return Decision::Unavailable;
            };
            match self
                .audience_decision(&key, &live, audience, deadline)
                .await
            {
                Some(decision) => decision,
                None => review_decision_after_renewal(store, bearer, &key, audience).await,
            }
        };
        if !matches!(
            decision,
            Decision::Allow {
                authorization: Some(_)
            }
        ) {
            return audited_review(journal, Some(&live.kind), Some(&person), facts, decision).await;
        }
        let authorization = match journal
            .record_source_swap(
                Some(&live.kind),
                Some(&person),
                facts.clone(),
                Outcome::Ok,
                None,
            )
            .await
        {
            Ok(correlation) => correlation,
            Err(error) => {
                tracing::error!(%error, "the review check could not be audited");
                return Decision::Unavailable;
            }
        };
        let Err((refused, reason)) = review_session_still_allowed(store, bearer, &key).await else {
            return decision;
        };
        if let Err(error) = journal
            .record_source_swap(
                Some(&live.kind),
                Some(&person),
                facts.credential_withheld_for(&authorization),
                Outcome::Refused,
                Some(reason),
            )
            .await
        {
            tracing::error!(%error, "the withheld review credential could not be audited");
        }
        refused
    }
}

async fn audited_review(
    journal: &Journal,
    kind: Option<&str>,
    person: Option<&str>,
    facts: CallFacts,
    decision: Decision,
) -> Decision {
    let (decision, outcome, reason) = match decision {
        Decision::Expired => (Decision::Expired, Outcome::Refused, Some("expired")),
        Decision::Refused => (Decision::Refused, Outcome::Refused, Some("refused")),
        Decision::ActingForUnsupported => (
            Decision::ActingForUnsupported,
            Outcome::Refused,
            Some(ProblemKind::ActingForUnsupported.suffix()),
        ),
        _ => (
            Decision::Unavailable,
            Outcome::Unavailable,
            Some("unavailable"),
        ),
    };
    match journal
        .record_source_swap(kind, person, facts, outcome, reason)
        .await
    {
        Ok(_) => decision,
        Err(error) => {
            tracing::error!(%error, "the review check could not be audited");
            Decision::Unavailable
        }
    }
}

/// Only the gateway reaches this listener. Its health routes carry no credential.
pub fn review_router<G: Grants>(checker: Checker<G>) -> Router {
    Router::new()
        .route("/healthz", get(healthy))
        .route("/readyz", get(readiness::<G>))
        .fallback(check::<G>)
        .with_state(checker)
}

async fn check<G: Grants>(State(checker): State<Checker<G>>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let decision = checker
        .decide_review(&parts.method, &parts.uri, &parts.headers)
        .await;
    tracing::info!(outcome = decision.outcome(), "review check");
    let allowed = matches!(
        decision,
        Decision::Allow {
            authorization: Some(_)
        }
    );
    let mut answer = decision.into_response();
    if allowed {
        super::set_removed_headers(answer.headers_mut(), &REVIEW_ALLOW_REMOVES);
    }
    answer
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::http::StatusCode;
    use registry_platform_oidc::call_context::ActingForContext;
    use serde_json::{Map, Value};

    use super::*;
    use crate::check::tests::{AuditLines, Harness, Reply, PERSON};
    use crate::store::{at_once, random_token, AudienceGrant, ChoiceStored, Session, SessionKey};
    use crate::wire::{
        ProblemKind, ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE, CALL_CONTEXT_HEADERS,
    };

    const FIXTURE: &str = include_str!("../../tests/gateway/runtime-review.yaml");
    const CASEWORK: &str = "https://casework.example/api";
    const REGISTRY: &str = "/review/source/v1/registry?accessProfile=reviewer";
    const PARTY: &str = "00000000-0000-4000-8000-000000000001";

    fn party_choice() -> ActingForContext {
        ActingForContext {
            register: PERSON.to_owned(),
            party: PARTY.to_owned(),
        }
    }

    struct ReviewFixture {
        lines: AuditLines,
        harness: Harness,
        router: Router,
        key: SessionKey,
        authorization: String,
    }

    impl ReviewFixture {
        fn new(lifetime: Option<Duration>) -> Self {
            let lines = AuditLines::default();
            let harness = Harness::with_functions(FIXTURE, &lines);
            let staff = match lifetime {
                Some(duration) => harness.sign_in_short("staff", duration),
                None => harness.sign_in("staff"),
            };
            let key = SessionKey::of_cookie(&staff);
            let authorization = harness
                .bearer(&staff, CASEWORK)
                .to_str()
                .expect("bearer")
                .to_owned();
            let router = review_router(harness.checker.clone());
            Self {
                lines,
                harness,
                router,
                key,
                authorization,
            }
        }

        async fn get(&self, path: &str) -> Reply {
            self.harness
                .send(
                    &self.router,
                    "GET",
                    path,
                    &[("authorization", self.authorization.as_str())],
                )
                .await
        }

        fn source_swap_responses(&self) -> Vec<Value> {
            self.lines
                .text()
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).expect("json line"))
                .filter(|entry| {
                    entry["phase"] == "response" && entry["record"]["action"] == "source-swap"
                })
                .collect()
        }
    }

    fn assert_unsupported_refusal(label: &str, reply: &Reply) {
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{label}: status");
        assert_eq!(
            reply.code(),
            ProblemKind::ActingForUnsupported.code(),
            "{label}: code"
        );
        assert_eq!(
            reply.header(ANSWER_MARKER_HEADER),
            Some(ANSWER_MARKER_VALUE),
            "{label}: answer marker"
        );
        assert_eq!(
            reply.header("cache-control"),
            Some("no-store"),
            "{label}: cache-control"
        );
        assert!(reply.authorization().is_none(), "{label}: no bearer");
        for name in CALL_CONTEXT_HEADERS {
            assert_eq!(
                reply.headers.get_all(name).iter().count(),
                0,
                "{label}: no {name}"
            );
        }
    }

    fn assert_withheld_source_swap(
        label: &str,
        lines: &AuditLines,
        entries: &[Value],
        expected_reason: &str,
    ) {
        let [authorized, withheld] = &entries[entries.len().saturating_sub(2)..] else {
            panic!("{label}: expected authorized and withheld source-swap audit responses");
        };
        assert_eq!(authorized["record"]["outcome"], "ok", "{label}: authorized");
        assert_eq!(withheld["record"]["outcome"], "refused", "{label}: outcome");
        assert_eq!(
            withheld["record"]["reason"], expected_reason,
            "{label}: reason"
        );
        assert_eq!(
            withheld["record"]["credentialWithheldFor"], authorized["correlation"],
            "{label}: credentialWithheldFor"
        );
        for entry in [authorized, withheld] {
            assert!(
                entry["record"].get("actingForRegister").is_none()
                    && entry["record"].get("actingForReference").is_none(),
                "{label}: source-swap must carry no party fields"
            );
        }
        assert!(
            !lines.text().contains(PARTY),
            "{label}: audit must not contain party UUID"
        );
    }

    #[tokio::test]
    async fn a_review_allow_without_a_credential_is_audited_as_unavailable() {
        let lines = AuditLines::default();
        let config = crate::config::tests::load(FIXTURE).expect("review configuration");
        let journal = lines.journal(&config);
        let decision = audited_review(
            &journal,
            Some("staff"),
            None,
            CallFacts::source_swap(),
            Decision::allow(None),
        )
        .await;

        assert!(matches!(decision, Decision::Unavailable));
        let swaps = lines.responses("source-swap");
        assert_eq!(swaps.len(), 1);
        assert_eq!(swaps[0]["outcome"], "unavailable");
        assert_eq!(swaps[0]["reason"], "unavailable");
    }

    #[tokio::test]
    async fn review_door_while_party_chosen_audits_source_swap_with_unsupported_reason_and_no_party(
    ) {
        let fx = ReviewFixture::new(Some(Duration::from_secs(10)));
        assert!(fx.harness.choose(&fx.key, party_choice()));
        // Move past the renewal threshold so an allowed read would renew.
        fx.harness.clock.advance(Duration::from_secs(6));

        // 1. Valid review read while party chosen -> 403 acting-for.unsupported,
        //    audited as source-swap with reason acting-for.unsupported and no party fields.
        let refused = fx.get(REGISTRY).await;
        assert_unsupported_refusal("chosen party", &refused);
        assert_eq!(
            fx.harness.issuer.refresh_calls(),
            0,
            "refused review read must not renew source token"
        );
        let swaps = fx.lines.responses("source-swap");
        assert_eq!(swaps.len(), 1);
        assert_eq!(swaps[0]["outcome"], "refused");
        assert_eq!(swaps[0]["reason"], ProblemKind::ActingForUnsupported.code());
        assert!(swaps[0].get("actingForRegister").is_none());
        assert!(swaps[0].get("actingForReference").is_none());
        assert!(!fx.lines.text().contains(PARTY));

        // 2. Invalid query while party chosen preserves 403 session.refused.
        let bad_query = fx
            .get("/review/source/v1/registry?accessProfile=wrong")
            .await;
        assert_eq!(bad_query.status, StatusCode::FORBIDDEN);
        assert_eq!(bad_query.code(), "session.refused");
        let swaps = fx.lines.responses("source-swap");
        assert_eq!(swaps.len(), 2);
        assert_eq!(swaps[1]["outcome"], "refused");
        assert_eq!(swaps[1]["reason"], "refused");

        // 3. Clearing the party restores ordinary review reads.
        assert!(fx.harness.clear_choice(&fx.key).is_some());
        let allowed = fx.get(REGISTRY).await;
        assert_eq!(allowed.status, StatusCode::OK);
        assert!(allowed.authorization().is_some());

        // 4. Journal failure while party chosen fails closed with 503 session.unavailable.
        assert!(fx.harness.choose(&fx.key, party_choice()));
        fx.lines.fail();
        let down = fx.get(REGISTRY).await;
        assert_eq!(down.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(down.code(), "session.unavailable");
        assert!(down.authorization().is_none());
    }

    #[tokio::test]
    async fn party_chosen_during_review_audit_withholds_the_source_credential() {
        // 1. Party chosen while awaiting source-swap audit -> withheld with 403 acting-for.unsupported.
        let fx = ReviewFixture::new(None);
        let store = fx.harness.store.clone();
        let key = fx.key;
        fx.lines.on_next_write(move || {
            let stored = at_once(store.set_acting_for(&key, None, party_choice()));
            assert_eq!(stored, Ok(ChoiceStored::Stored));
        });
        let withheld = fx.get(REGISTRY).await;
        assert_unsupported_refusal("party chosen during audit", &withheld);
        let entries = fx.source_swap_responses();
        assert_eq!(entries.len(), 2);
        assert_withheld_source_swap(
            "party chosen during audit",
            &fx.lines,
            &entries,
            ProblemKind::ActingForUnsupported.suffix(),
        );

        // 2. Ambiguous bearer plus chosen party during audit preserves 403 session.refused.
        let fx = ReviewFixture::new(None);
        let access = at_once(fx.harness.store.read(&fx.key, false))
            .expect("store")
            .and_then(|view| view.access(CASEWORK))
            .expect("grant");
        let store = fx.harness.store.clone();
        let key = fx.key;
        fx.lines.on_next_write(move || {
            let stored = at_once(store.set_acting_for(&key, None, party_choice()));
            assert_eq!(stored, Ok(ChoiceStored::Stored));
            let other = SessionKey::of_cookie(&random_token().expect("cookie"));
            let _ = at_once(store.insert(
                &other,
                Session::new(
                    "staff".into(),
                    "https://id.example".into(),
                    "another-reviewer".into(),
                    Map::new(),
                    vec![AudienceGrant {
                        audience: CASEWORK.into(),
                        access_token: access.token,
                        expires_at: access.expires_at,
                        issued_at: access.issued_at,
                        refresh_token: None,
                    }],
                    access.expires_at,
                ),
            ))
            .expect("store")
            .expect("room");
        });
        let ambiguous = fx.get(REGISTRY).await;
        assert_eq!(ambiguous.status, StatusCode::FORBIDDEN);
        assert_eq!(ambiguous.code(), "session.refused");
        assert!(ambiguous.authorization().is_none());
        let entries = fx.source_swap_responses();
        assert_eq!(entries.len(), 2);
        assert_withheld_source_swap("ambiguous during audit", &fx.lines, &entries, "refused");

        // 3. Session sign-out during audit preserves 401 session.expired.
        let fx = ReviewFixture::new(None);
        let store = fx.harness.store.clone();
        let key = fx.key;
        fx.lines.on_next_write(move || {
            assert!(at_once(store.remove(&key)).expect("store").is_some());
        });
        let expired = fx.get(REGISTRY).await;
        assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
        assert_eq!(expired.code(), "session.expired");
        assert!(expired.authorization().is_none());
        let entries = fx.source_swap_responses();
        assert_eq!(entries.len(), 2);
        assert_withheld_source_swap("sign-out during audit", &fx.lines, &entries, "expired");
    }
}
