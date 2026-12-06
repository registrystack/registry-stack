// SPDX-License-Identifier: Apache-2.0

//! Casework's private check for BReg review reads.

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Uri};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use tokio::time::Instant;

use super::{clean_path, healthy, readiness, single_header, Checker, Decision};
use crate::grants::Grants;
use crate::journal::{CallFacts, Journal, Outcome};
use crate::store::ReviewMatch;

/// The prefix Envoy adds to a review check.
pub const REVIEW_CHECK_PREFIX: &str = "/review";
/// The prefix Envoy routes to the fixed BReg source.
pub const SOURCE_PREFIX: &str = "/source/";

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

impl<G: Grants> Checker<G> {
    async fn decide_review(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> Decision {
        let deadline = Instant::now() + self.inner.config.check_timeout();
        let Some(bearer) = bearer(headers) else {
            return Decision::Refused;
        };
        let store = &self.inner.store;
        let matched = store.review_session(bearer);
        if matches!(matched, ReviewMatch::Missing) {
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
        let ReviewMatch::One(key) = matched else {
            return audited_review(journal, None, None, facts, Decision::Refused).await;
        };
        let Some(live) = store.still_live(&key) else {
            return audited_review(journal, None, None, facts, Decision::Expired).await;
        };
        let (_, person) = match self.caller_pseudonym(&key) {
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
        let decision = if allowed {
            if !journal.ready().await {
                tracing::error!("the review check's audit journal is unavailable");
                return Decision::Unavailable;
            }
            let Some(audience) = config.audience_of(&reads.source_audience) else {
                return Decision::Unavailable;
            };
            let decision = self.audience_call(&key, &live, audience, deadline).await;
            // The Casework credential can expire, or a session can end,
            // while the source grant is being renewed.
            match store.review_session(bearer) {
                ReviewMatch::One(current) if current == key => decision,
                ReviewMatch::Ambiguous => Decision::Refused,
                _ => Decision::Expired,
            }
        } else {
            Decision::Refused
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
        let (refused, reason) = match store.review_session(bearer) {
            ReviewMatch::One(current) if current == key => return decision,
            ReviewMatch::Ambiguous => (Decision::Refused, "refused"),
            _ => (Decision::Expired, "expired"),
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
        answer.headers_mut().insert(
            "x-envoy-auth-headers-to-remove",
            HeaderValue::from_static("cookie"),
        );
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::tests::AuditLines;

    #[tokio::test]
    async fn a_review_allow_without_a_credential_is_audited_as_unavailable() {
        let lines = AuditLines::default();
        let config =
            crate::config::tests::load(include_str!("../../tests/gateway/runtime-review.yaml"))
                .expect("review configuration");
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
}
