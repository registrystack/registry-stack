// SPDX-License-Identifier: Apache-2.0

//! The pass door: the check the gateway's internal listener calls.
//!
//! A function's host calls a product through the internal listener with its
//! call pass as the one bearer, at `/products/<product>/...`, acting as the
//! caller. The gateway forwards the original method and path under
//! [`PASS_CHECK_PREFIX`]. The door finds the pass, checks its deadline, the
//! authority the host acts under, that the product is one the pass may reach,
//! that the product's module admits the holder's sign-in kind, and that the
//! holder's session still lives, then answers with the person's token for
//! that module, renewed when due. Each swap presented with a live pass is
//! recorded before the door answers, a refused one included; one the journal
//! cannot record is unavailable. Every swap presented with a pass the table
//! still knows is counted into the pass's end. A `DELETE` of [`RELEASE_PATH`]
//! gives a pass back early, with the function's status and bundle digest for
//! the pass's end.
//!
//! The router here is served on the pass listener only, which only the
//! gateway reaches. It never reads a cookie: a request that carries one is
//! refused.

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use registry_platform_httputil::BearerToken;
use tokio::time::Instant;

use super::{clean_path, healthy, single_header, Checker, Decision};
use crate::config::{ModuleConfig, RELEASE_PATH};
use crate::grants::Grants;
use crate::journal::{Action, CallFacts, Outcome};
use crate::pass::{Lookup, PassGrant, PassHolder, Release};
use crate::wire::{ProblemKind, ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE, TRACEPARENT_HEADER};
use crate::wire::{
    BUNDLE_DIGEST_HEADER, DECLARATION_DIGEST_HEADER, FUNCTION_AUTHORITY_HEADER,
    FUNCTION_STATUS_HEADER, PRODUCT_REFUSED_HEADER, PUBLIC_PASS_HEADER, SOURCE_PROFILE_HEADER,
};

/// The path prefix the internal listener adds to the original path.
pub const PASS_CHECK_PREFIX: &str = "/pass";

/// The path under which a function's host reaches a product on the internal
/// listener: `/products/<product>` and the paths below it.
pub const PRODUCTS_PREFIX: &str = "/products/";

/// The authority of the person who called the function through a page.
const CALLER_AUTHORITY: &str = "caller";

/// The function's declared service authority, limited to its named products.
const SERVICE_AUTHORITY: &str = "service";

/// The headers the gateway removes from a swapped call before it goes on.
const SWAP_REMOVES: &str = "cookie,registry-function-authority,\
                            registry-declaration-digest,registry-bundle-digest";
const PUBLIC_SWAP_REMOVES: &str = "cookie,registry-function-authority,registry-declaration-digest,\
    registry-bundle-digest,traceparent,tracestate,baggage,x-request-id,user-agent,x-forwarded-for,forwarded";

/// What the door decided for one request.
#[derive(Debug)]
enum Answer {
    /// Refuse, or report the session: the check's own decisions.
    Decided(Decision),
    /// The person's token for the module, with the call's trace context.
    /// It holds the token itself, so no allow leaves the door without one.
    Swapped {
        token: BearerToken,
        traceparent: Option<String>,
    },
    /// 204: the pass was given back.
    Released,
}

impl Answer {
    fn into_response(self) -> Response {
        match self {
            Self::Decided(decision) => decision.into_response(),
            Self::Swapped { token, traceparent } => {
                let mut response = Decision::Allow {
                    authorization: Some(token),
                }
                .into_response();
                let headers = response.headers_mut();
                // What the binding sent is for the door alone.
                headers.insert(
                    axum::http::HeaderName::from_static("x-envoy-auth-headers-to-remove"),
                    axum::http::HeaderValue::from_static(if traceparent.is_some() {
                        SWAP_REMOVES
                    } else {
                        PUBLIC_SWAP_REMOVES
                    }),
                );
                if let Some(traceparent) = traceparent {
                    headers.insert(
                        axum::http::HeaderName::from_static(TRACEPARENT_HEADER),
                        axum::http::HeaderValue::from_str(&traceparent)
                            .expect("a traceparent is hex and dashes"),
                    );
                }
                response
            }
            Self::Released => {
                let mut response = Response::new(Body::empty());
                *response.status_mut() = StatusCode::NO_CONTENT;
                let headers = response.headers_mut();
                headers.insert(
                    header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                );
                headers.insert(
                    axum::http::HeaderName::from_static(ANSWER_MARKER_HEADER),
                    axum::http::HeaderValue::from_static(ANSWER_MARKER_VALUE),
                );
                response
            }
        }
    }

    fn outcome(&self) -> &'static str {
        match self {
            Self::Decided(decision) => decision.outcome(),
            Self::Swapped { .. } => "allow",
            Self::Released => "released",
        }
    }
}

/// The product a path on the internal listener names, and the rest of the
/// path below it: `/products/<product>` gives an empty rest, and
/// `/products/<product>/<rest>` gives `/<rest>`.
fn product_path(path: &str) -> Option<(&str, &str)> {
    let named = path.strip_prefix(PRODUCTS_PREFIX)?;
    let (product, rest) = named
        .find('/')
        .map_or((named, ""), |slash| named.split_at(slash));
    (!product.is_empty()).then_some((product, rest))
}

/// The door's answer to a swap the check allowed, with a fresh span of the
/// call's trace. An allow without the person's token would send the pass on
/// to the product, so it is the service's own unavailable answer instead.
fn swapped(allowed: Decision, call_id: &str) -> Answer {
    let Decision::Allow {
        authorization: Some(token),
    } = allowed
    else {
        if matches!(allowed, Decision::Allow { .. }) {
            tracing::error!("a pass swap was refused: the allow carried no token");
            return Answer::Decided(Decision::Unavailable);
        }
        return Answer::Decided(allowed);
    };
    match super::random_hex(8) {
        Ok(span) => Answer::Swapped {
            token,
            traceparent: Some(format!("00-{call_id}-{span}-01")),
        },
        Err(error) => {
            tracing::error!(%error, "the operating system random source failed");
            Answer::Decided(Decision::Unavailable)
        }
    }
}

/// The declaration digest a swap sent, as the log names it: 64 lower-case
/// hex, or what was wrong with it.
fn sent_digest(sent: Result<Option<&str>, ()>) -> &str {
    match sent {
        Ok(Some(digest)) if is_hex_digest(digest) => digest,
        Ok(Some(_)) => "malformed",
        Ok(None) => "absent",
        Err(()) => "repeated",
    }
}

/// Whether `digest` is 64 lower-case hex digits.
fn is_hex_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The bundle digest the binding sent, when it sent one, once, of the shape
/// the binding writes: 64 lower-case hex.
fn bundle_digest(headers: &HeaderMap) -> Option<&str> {
    let digest = single_header(headers, BUNDLE_DIGEST_HEADER).ok()??;
    is_hex_digest(digest).then_some(digest)
}

/// The status the function answered, sent once on release as three digits
/// of an HTTP status.
fn function_status(headers: &HeaderMap) -> Option<u16> {
    let status = single_header(headers, FUNCTION_STATUS_HEADER).ok()??;
    if status.len() != 3 || !status.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    status
        .parse()
        .ok()
        .filter(|status| (100..=599).contains(status))
}

/// How a swap presented with a pass counts into the pass's end.
enum Counted {
    /// The table counted it while finding the pass no longer works.
    Already,
    /// It got the token.
    Ok,
    Refused,
}

/// The one call pass a request presents as its bearer, when it presents
/// exactly one `Authorization` value of the form `Bearer rsp1_...`.
fn presented_pass(headers: &HeaderMap) -> Option<&str> {
    let value = single_header(headers, header::AUTHORIZATION.as_str()).ok()??;
    let pass = value.strip_prefix("Bearer ")?;
    crate::pass::well_formed_pass(pass).then_some(pass)
}

impl<G: Grants> Checker<G> {
    /// Decide a request the internal listener forwarded: `target` is the
    /// path with query as the gateway sent it, `/pass` prefix included.
    async fn decide_pass(&self, method: &Method, target: &str, headers: &HeaderMap) -> Answer {
        let deadline = Instant::now() + self.inner.config.check_timeout();
        let refused = Answer::Decided(Decision::Refused);
        // Anything but one bearer of the pass's shape is no pass at all.
        let Some(pass) = presented_pass(headers) else {
            return refused;
        };
        let path = target
            .strip_prefix(PASS_CHECK_PREFIX)
            .map(|rest| rest.split_once('?').map_or(rest, |(path, _)| path))
            .filter(|path| clean_path(path));
        // A host holds no cookie and selects no source: a request with
        // either did not come from a function's host as it should.
        let forbidden_headers =
            headers.contains_key(header::COOKIE) || headers.contains_key(SOURCE_PROFILE_HEADER);
        if path == Some(RELEASE_PATH) && !forbidden_headers {
            if method != Method::DELETE {
                return refused;
            }
            // Release is best effort, and a pass that ended at its
            // deadline is the ordinary case: every pass of the right shape
            // is answered alike.
            self.inner.passes.release_with(
                pass,
                Release {
                    status: function_status(headers),
                    bundle_digest: bundle_digest(headers).map(str::to_owned),
                    product_refused: single_header(headers, PRODUCT_REFUSED_HEADER)
                        == Ok(Some("true")),
                },
            );
            return Answer::Released;
        }
        // The host names a product, never a module's own path.
        let target = path.and_then(product_path);
        let lookup = target.map_or_else(
            || self.inner.passes.lookup(pass),
            |(product, _)| self.inner.passes.lookup_swap(pass, product),
        );
        let Some((product, rest)) = target.filter(|_| !forbidden_headers) else {
            let Lookup::Live(grant) = lookup else {
                return refused;
            };
            let (module, rest) = target.map_or((None, ""), |(product, rest)| {
                let service = service_authority(headers);
                let module = self
                    .swap_module(&grant, product, service)
                    .or_else(|| self.swap_module(&grant, product, !service));
                (module, rest)
            });
            let facts = swap_facts(&grant, method, module, rest, headers);
            let (answer, _) = self.refuse_swap(&grant, facts, SwapRefusal::REFUSED).await;
            if let Some((product, _)) = target {
                self.inner.passes.count_swap(pass, product, false);
            }
            return answer;
        };
        let grant = match lookup {
            Lookup::Live(grant) => grant,
            Lookup::Ended => return Answer::Decided(Decision::CallEnded),
            Lookup::SessionEnded => return Answer::Decided(Decision::Expired),
            Lookup::OtherBoot => return Answer::Decided(Decision::Restarted),
            Lookup::NotAPass => return refused,
        };
        let (answer, counted) = self
            .swap_live(&grant, pass, method, (product, rest), headers, deadline)
            .await;
        match counted {
            Counted::Already => {}
            Counted::Ok => self.inner.passes.count_swap(pass, product, true),
            Counted::Refused => self.inner.passes.count_swap(pass, product, false),
        }
        answer
    }

    fn swap_module(
        &self,
        grant: &PassGrant,
        product: &str,
        service: bool,
    ) -> Option<&ModuleConfig> {
        let id = if service {
            grant.service_module_of(product)
        } else {
            grant.module_of(product)
        }?;
        self.inner
            .config
            .modules
            .iter()
            .find(|module| module.id.as_str() == id)
    }

    /// Decide a swap presented with the live pass of `grant` to `product`,
    /// at `rest` below it. Every answer but one for a pass that stopped
    /// working meanwhile is recorded before it leaves.
    async fn swap_live(
        &self,
        grant: &PassGrant,
        pass: &str,
        method: &Method,
        (product, rest): (&str, &str),
        headers: &HeaderMap,
        deadline: Instant,
    ) -> (Answer, Counted) {
        let config = &self.inner.config;
        let authority = single_header(headers, FUNCTION_AUTHORITY_HEADER);
        let service = authority == Ok(Some(SERVICE_AUTHORITY));
        let module = self.swap_module(grant, product, service);
        let audit_module = module.or_else(|| self.swap_module(grant, product, !service));
        let facts = swap_facts(grant, method, audit_module, rest, headers);
        let refused = SwapRefusal::REFUSED;
        // Read after the lookup, so an ended pass says so whatever the host
        // sent.
        let allowed = match authority {
            Ok(Some(SERVICE_AUTHORITY)) => grant.as_service.is_some(),
            Ok(Some(CALLER_AUTHORITY)) => !grant.holder.is_public(),
            _ => false,
        };
        if !allowed {
            return self.refuse_swap(grant, facts, refused).await;
        }
        // The bundle was built from the declaration the runtime file was
        // generated from, or the call is refused.
        let expected = match &grant.holder {
            PassHolder::Public { declaration } => Some(declaration.as_str()),
            _ => config.declaration_digest(),
        };
        let sent = single_header(headers, DECLARATION_DIGEST_HEADER);
        if expected.is_none() || sent != Ok(expected) {
            if !grant.holder.is_public() {
                tracing::warn!(
                    expected = expected.unwrap_or("none"),
                    sent = sent_digest(sent),
                    "a pass swap was refused: the declaration digest differs"
                );
            }
            let mismatch = SwapRefusal {
                outcome: Outcome::Refused,
                problem: ProblemKind::DeclarationMismatch,
                answer: Decision::DeclarationMismatch,
            };
            return self.refuse_swap(grant, facts, mismatch).await;
        }
        let Some(module) = module else {
            return self.refuse_swap(grant, facts, refused).await;
        };
        if service {
            return self
                .swap_service(grant, pass, (product, module), facts, deadline)
                .await;
        }
        let PassHolder::Person { session, kind, .. } = &grant.holder else {
            return self.refuse_swap(grant, facts, refused).await;
        };
        if !module.admits(kind) {
            return self.refuse_swap(grant, facts, refused).await;
        }
        // A session that is over ends its passes: the swap is answered as
        // for a pass that stopped working.
        let Some(live) = self.inner.store.still_live(session) else {
            return (Answer::Decided(Decision::Expired), Counted::Refused);
        };
        // A swap the journal cannot record is refused before the issuer is
        // asked to renew the token.
        match &self.inner.journal {
            Some(journal) if journal.ready().await => {}
            Some(_) => {
                tracing::error!("a pass swap was refused: the audit journal is not ready");
                return (Answer::Decided(Decision::Unavailable), Counted::Refused);
            }
            None => {
                tracing::error!("a pass swap was refused: the service has no audit journal");
                return (Answer::Decided(Decision::Unavailable), Counted::Refused);
            }
        }
        let decision = self.module_call(module, session, &live, deadline).await;
        match decision {
            Decision::Allow { .. } => {}
            Decision::Refused => return self.refuse_swap(grant, facts, refused).await,
            Decision::Unavailable => {
                let unavailable = SwapRefusal {
                    outcome: Outcome::Unavailable,
                    problem: ProblemKind::Unavailable,
                    answer: Decision::Unavailable,
                };
                return self.refuse_swap(grant, facts, unavailable).await;
            }
            // A renewal the issuer refused ended the session.
            other => return (Answer::Decided(other), Counted::Refused),
        }
        // A renewal can take a while: the pass may have been released, or
        // its session ended, meanwhile.
        match self.inner.passes.lookup_swap(pass, product) {
            Lookup::Live(_) if self.inner.store.still_live(session).is_some() => {}
            Lookup::Live(_) => return (Answer::Decided(Decision::Expired), Counted::Refused),
            Lookup::SessionEnded => return (Answer::Decided(Decision::Expired), Counted::Already),
            _ => return (Answer::Decided(Decision::CallEnded), Counted::Already),
        }
        self.record_swap(grant, pass, facts, decision).await
    }

    async fn swap_service(
        &self,
        grant: &PassGrant,
        pass: &str,
        (product, module): (&str, &ModuleConfig),
        facts: CallFacts,
        deadline: Instant,
    ) -> (Answer, Counted) {
        let inner = &self.inner;
        let unavailable = SwapRefusal {
            outcome: Outcome::Unavailable,
            problem: ProblemKind::Unavailable,
            answer: Decision::Unavailable,
        };
        let (Some(service), Some(tokens), Some(audience), Some(journal)) = (
            &grant.as_service,
            &inner.service_tokens,
            inner.config.module_audience(module),
            &inner.journal,
        ) else {
            return self.refuse_swap(grant, facts, unavailable).await;
        };
        if !journal.ready().await {
            if !grant.holder.is_public() {
                tracing::error!("a service swap was refused: the audit journal is not ready");
            }
            return (Answer::Decided(Decision::Unavailable), Counted::Refused);
        }
        if let Err(refusal) = self.swap_liveness(grant, pass) {
            return self.refuse_swap(grant, facts, refusal).await;
        }
        if let Err(error) = inner.passes.charge_service_call(pass).await {
            let refusal = match error {
                crate::pass::ServiceChargeError::Limited(retry_after) => SwapRefusal {
                    outcome: Outcome::Refused,
                    problem: ProblemKind::RateLimited,
                    answer: Decision::RateLimited { retry_after },
                },
                crate::pass::ServiceChargeError::Ended => SwapRefusal {
                    outcome: Outcome::Refused,
                    problem: ProblemKind::CallEnded,
                    answer: Decision::CallEnded,
                },
                crate::pass::ServiceChargeError::Unavailable => unavailable,
            };
            return self.refuse_swap(grant, facts, refusal).await;
        }
        let remaining = grant.deadline.saturating_duration_since(inner.passes.now());
        let deadline = deadline.min(Instant::now() + remaining);
        let Some(token) = tokens
            .token(&service.role, product, audience, journal, deadline)
            .await
        else {
            return self.refuse_swap(grant, facts, unavailable).await;
        };
        if let Err(refusal) = self.swap_liveness(grant, pass) {
            return self.refuse_swap(grant, facts, refusal).await;
        }
        if grant.holder.is_public() {
            return (
                Answer::Swapped {
                    token,
                    traceparent: None,
                },
                Counted::Ok,
            );
        }
        self.record_swap(grant, pass, facts, Decision::allow(Some(token)))
            .await
    }

    fn swap_liveness(&self, grant: &PassGrant, pass: &str) -> Result<(), SwapRefusal> {
        if let PassHolder::Person { session, .. } = &grant.holder {
            if self.inner.store.still_live(session).is_none() {
                return Err(SwapRefusal {
                    outcome: Outcome::Refused,
                    problem: ProblemKind::Expired,
                    answer: Decision::Expired,
                });
            }
        }
        if !matches!(self.inner.passes.lookup(pass), Lookup::Live(_)) {
            return Err(SwapRefusal {
                outcome: Outcome::Refused,
                problem: ProblemKind::CallEnded,
                answer: Decision::CallEnded,
            });
        }
        Ok(())
    }

    /// Record a refused swap, then give its answer; one the journal cannot
    /// record is unavailable.
    async fn refuse_swap(
        &self,
        grant: &PassGrant,
        facts: CallFacts,
        refusal: SwapRefusal,
    ) -> (Answer, Counted) {
        if grant.holder.is_public() {
            return (Answer::Decided(refusal.answer), Counted::Refused);
        }
        let answer = match self
            .journal_swap(
                grant,
                facts,
                refusal.outcome,
                Some(refusal.problem.suffix()),
            )
            .await
        {
            Ok(_) => refusal.answer,
            Err(()) => Decision::Unavailable,
        };
        (Answer::Decided(answer), Counted::Refused)
    }

    /// Record authorization before releasing the credential, then check
    /// that it still holds at release. A later refusal refers to the
    /// authorization's audit correlation.
    async fn record_swap(
        &self,
        grant: &PassGrant,
        pass: &str,
        facts: CallFacts,
        allowed: Decision,
    ) -> (Answer, Counted) {
        let Ok(authorization) = self
            .journal_swap(grant, facts.clone(), Outcome::Ok, None)
            .await
        else {
            return (Answer::Decided(Decision::Unavailable), Counted::Refused);
        };
        if let Err(refusal) = self.swap_liveness(grant, pass) {
            let _ = self
                .journal_swap(
                    grant,
                    facts.credential_withheld_for(&authorization),
                    refusal.outcome,
                    Some(refusal.problem.suffix()),
                )
                .await; // journal_swap logs a failed write; the credential is already withheld.
            return (Answer::Decided(refusal.answer), Counted::Refused);
        }
        match swapped(allowed, &grant.call_id) {
            answer @ Answer::Swapped { .. } => (answer, Counted::Ok),
            answer => (answer, Counted::Refused),
        }
    }

    async fn journal_swap(
        &self,
        grant: &PassGrant,
        facts: CallFacts,
        outcome: Outcome,
        reason: Option<&str>,
    ) -> Result<String, ()> {
        let Some(journal) = &self.inner.journal else {
            tracing::error!("a pass swap was refused: the service has no audit journal");
            return Err(());
        };
        journal
            .record_holder(Action::FunctionSwap, &grant.holder, facts, outcome, reason)
            .await
            .map_err(|error| {
                tracing::error!(%error, "a pass swap was refused: it could not be audited");
            })
    }
}

fn swap_facts(
    grant: &PassGrant,
    method: &Method,
    module: Option<&ModuleConfig>,
    rest: &str,
    headers: &HeaderMap,
) -> CallFacts {
    // Use the path below the product, as the gateway's access log does.
    let route = if rest.is_empty() { "/" } else { rest };
    let mut facts = CallFacts::swap(&grant.function, &grant.call_id)
        .route(route)
        .method_class(*method == Method::GET || *method == Method::HEAD)
        .bundle_digest(bundle_digest(headers));
    if let Ok(Some(named @ (CALLER_AUTHORITY | SERVICE_AUTHORITY))) =
        single_header(headers, FUNCTION_AUTHORITY_HEADER)
    {
        facts = facts.authority(named);
        if named == SERVICE_AUTHORITY {
            facts = facts.service_role(
                grant
                    .as_service
                    .as_ref()
                    .map(|service| service.role.as_str()),
            );
        }
    }
    if let Some(module) = module {
        facts = facts.module(module.id.as_str(), module.product.map(|kind| kind.as_str()));
    }
    facts
}

fn service_authority(headers: &HeaderMap) -> bool {
    single_header(headers, FUNCTION_AUTHORITY_HEADER) == Ok(Some(SERVICE_AUTHORITY))
}

/// A swap refused on a live pass: recorded with this outcome and the
/// problem's suffix as its reason, then answered.
struct SwapRefusal {
    outcome: Outcome,
    problem: ProblemKind,
    answer: Decision,
}

impl SwapRefusal {
    const REFUSED: Self = Self {
        outcome: Outcome::Refused,
        problem: ProblemKind::Refused,
        answer: Decision::Refused,
    };
}

/// The router for the pass listener: the door itself, `/healthz`, `/readyz`.
pub fn pass_router<G: Grants>(checker: Checker<G>) -> Router {
    Router::new()
        .route("/healthz", get(healthy))
        .route("/readyz", get(super::readiness::<G>))
        .fallback(pass_handler::<G>)
        .with_state(checker)
}

async fn pass_handler<G: Grants>(State(checker): State<Checker<G>>, request: Request) -> Response {
    let target = request
        .uri()
        .path_and_query()
        .map_or("", |target| target.as_str());
    let public_functions = checker.inner.public_calls.is_some();
    let public = public_functions
        && presented_pass(request.headers())
            .and_then(|pass| checker.inner.passes.public_holder(pass))
            .unwrap_or(true);
    let answer = checker
        .decide_pass(request.method(), target, request.headers())
        .await;
    if !public {
        tracing::info!(outcome = answer.outcome(), "pass check");
    }
    let mut response = answer.into_response();
    if public_functions {
        response.headers_mut().insert(
            PUBLIC_PASS_HEADER,
            axum::http::HeaderValue::from_static(if public { "true" } else { "false" }),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::http::StatusCode;

    use serde_json::{json, Value};

    use super::super::tests::{captured_logs, AuditLines, Harness, Reply, PERSON};
    use super::*;
    use crate::pass::PassProduct;
    use crate::store::SessionKey;

    const CASEWORK: &str = "https://casework.example/api";

    /// The declaration digest the runtime file holds, as the binding sends
    /// it: bare hex.
    const DECLARATION: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    /// No allow leaves the pass door without the person's token: an allow
    /// without one would send the pass itself on to the product.
    #[test]
    fn every_allow_on_the_pass_door_carries_authorization() {
        let token = registry_platform_httputil::BearerToken::new("token-value").expect("token");
        let allowed = swapped(
            Decision::Allow {
                authorization: Some(token),
            },
            "0123456789abcdef0123456789abcdef",
        );
        let response = allowed.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::AUTHORIZATION)
                .map(|value| value.to_str().expect("ascii")),
            Some("Bearer token-value")
        );
        let removed = response
            .headers()
            .get("x-envoy-auth-headers-to-remove")
            .expect("removal list")
            .to_str()
            .expect("ascii");
        assert!(
            !removed.split(',').any(|name| name == "authorization"),
            "{removed}"
        );
        // An allow without a token is the service's own unavailable answer,
        // never an allow.
        let response = swapped(
            Decision::Allow {
                authorization: None,
            },
            "0123456789abcdef0123456789abcdef",
        )
        .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().get(header::AUTHORIZATION).is_none());
        assert!(response
            .headers()
            .get("x-envoy-auth-headers-to-remove")
            .is_none());
        assert_eq!(
            response
                .headers()
                .get(ANSWER_MARKER_HEADER)
                .map(|value| value.to_str().expect("ascii")),
            Some(ANSWER_MARKER_VALUE)
        );
        // Any other decision passes through as it is.
        let response =
            swapped(Decision::Expired, "0123456789abcdef0123456789abcdef").into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// The runtime file of [`harness`]: one function the citizen and staff
    /// may call, reaching the `permits` product through the BReg module and
    /// the `casework` product through the Casework module.
    fn text() -> String {
        crate::config::functions_tests::with_function()
            .replace(
                "{product: documents, module: documents}",
                "{product: casework, module: casework}",
            )
            .replace(
                "signIns: [citizen]\npages",
                "signIns: [citizen, staff]\npages",
            )
    }

    fn harness(lines: &AuditLines) -> Harness {
        Harness::with_functions(&text(), lines)
    }

    impl Harness {
        /// A pass minted by a page call for a session of `kind`, and that
        /// session's cookie.
        async fn pass_for(&self, kind: &str) -> (String, String) {
            let cookie = self.sign_in(kind);
            (self.pass_of(&cookie).await, cookie)
        }

        /// A pass minted by a page call for the session of `cookie`.
        async fn pass_of(&self, cookie: &str) -> String {
            let reply = self.function(cookie, "POST").await;
            assert_eq!(reply.status, StatusCode::OK);
            reply.header("registry-call-pass").expect("pass").to_owned()
        }

        async fn door(&self, method: &str, target: &str, headers: &[(&str, &str)]) -> Reply {
            self.send(&self.pass_router(), method, target, headers)
                .await
        }

        /// Give `pass` back as the binding does, with what it sends.
        async fn release(&self, pass: &str, extra: &[(&str, &str)]) -> Reply {
            let bearer = format!("Bearer {pass}");
            let mut headers = vec![("authorization", bearer.as_str())];
            headers.extend_from_slice(extra);
            self.door("DELETE", "/pass/registry-call-pass", &headers)
                .await
        }

        /// A swap as the binding sends it: the pass as bearer, acting as the
        /// caller.
        async fn swap(&self, pass: &str, target: &str) -> Reply {
            let bearer = format!("Bearer {pass}");
            self.door(
                "GET",
                target,
                &[
                    ("authorization", &bearer),
                    ("registry-function-authority", "caller"),
                    ("registry-declaration-digest", DECLARATION),
                ],
            )
            .await
        }
    }

    #[tokio::test]
    async fn unsigned_public_pass_stays_on_its_service_declaration_and_counts_its_end() {
        let lines = AuditLines::default();
        let runtime = crate::config::functions_tests::with_public_function();
        let harness = Harness::with_functions(&runtime, &lines);
        let admit = || harness.call("GET", "/check/api/functions/renew", &[]);
        let admitted = admit().await;
        assert_eq!(admitted.status, StatusCode::OK);
        let pass = admitted.header("registry-call-pass").expect("public pass");
        let bearer = format!("Bearer {pass}");
        for (target, authority, declaration, status) in [
            (
                "/pass/products/permits/records",
                "caller",
                DECLARATION,
                StatusCode::FORBIDDEN,
            ),
            (
                "/pass/products/casework/records",
                "service",
                DECLARATION,
                StatusCode::FORBIDDEN,
            ),
            (
                "/pass/products/permits/records",
                "service",
                &"e".repeat(64),
                StatusCode::CONFLICT,
            ),
        ] {
            let reply = harness
                .door(
                    "GET",
                    target,
                    &[
                        ("authorization", &bearer),
                        (FUNCTION_AUTHORITY_HEADER, authority),
                        (DECLARATION_DIGEST_HEADER, declaration),
                    ],
                )
                .await;
            assert_eq!(reply.status, status);
            assert_eq!(reply.authorization(), None);
            assert_eq!(reply.header(PUBLIC_PASS_HEADER), Some("true"));
        }
        let released = harness
            .release(
                pass,
                &[
                    (FUNCTION_STATUS_HEADER, "403"),
                    (PRODUCT_REFUSED_HEADER, "true"),
                ],
            )
            .await;
        assert_eq!(released.status, StatusCode::NO_CONTENT);
        assert_eq!(released.header(PUBLIC_PASS_HEADER), Some("true"));

        // A handler can catch a product refusal. The host still sends the
        // refusal marker together with whatever final status it can deliver.
        let product_refusal = (PRODUCT_REFUSED_HEADER, "true");
        let completions: &[&[(&str, &str)]] = &[
            &[(FUNCTION_STATUS_HEADER, "200"), product_refusal],
            &[(FUNCTION_STATUS_HEADER, "302"), product_refusal],
            &[(FUNCTION_STATUS_HEADER, "404")],
            &[(FUNCTION_STATUS_HEADER, "500")],
            &[(FUNCTION_STATUS_HEADER, "500"), product_refusal],
            &[product_refusal],
        ];
        for headers in completions {
            let admitted = admit().await;
            assert_eq!(admitted.status, StatusCode::OK);
            let pass = admitted.header("registry-call-pass").expect("public pass");
            assert_eq!(
                harness.release(pass, headers).await.status,
                StatusCode::NO_CONTENT,
            );
        }
        assert!(lines.text().is_empty());
        harness.clock.advance(std::time::Duration::from_secs(60));
        harness
            .checker
            .live_calls()
            .public_calls
            .unwrap()
            .flush(false)
            .await;
        let collected: Vec<Value> = lines
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("audit entry"))
            .collect();
        let expected = [("served", 2), ("refused-by-product", 1), ("failed", 4)];
        assert_eq!(collected.len(), expected.len(), "{collected:?}");
        for (entry, (outcome, count)) in collected.iter().zip(expected) {
            assert_eq!(entry["record"]["outcome"], outcome);
            assert_eq!(entry["record"]["count"], count);
            assert_eq!(entry["record"]["declarationDigest"], DECLARATION);
        }
    }

    /// A swap presented with a pass that is not live, or with no pass at
    /// all, writes nothing to the audit journal.
    #[tokio::test]
    async fn a_swap_without_a_live_pass_writes_no_journal_entry() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let admitted = lines.text();
        assert_eq!(admitted.lines().count(), 2, "{admitted}");
        let unknown = format!("{}{}", &pass[..pass.len() - 43], "A".repeat(43));
        let other_boot = format!("rsp1_zzzzzzzz_{}", &pass[pass.len() - 43..]);
        assert_eq!(
            harness
                .door(
                    "DELETE",
                    "/pass/registry-call-pass",
                    &[("authorization", &format!("Bearer {pass}"))]
                )
                .await
                .status,
            StatusCode::NO_CONTENT
        );
        for _ in 0..20 {
            for bearer in [
                pass.as_str(),
                unknown.as_str(),
                other_boot.as_str(),
                "not-a-pass",
            ] {
                let reply = harness.swap(bearer, "/pass/products/permits/records").await;
                assert_ne!(reply.status, StatusCode::OK, "{bearer}");
            }
        }
        // The release itself is not a swap, and wrote nothing either.
        assert_eq!(lines.text(), admitted);
    }

    /// The one `function-end` record in `lines`, once every end handed to
    /// the journal is written.
    async fn the_end(harness: &Harness, lines: &AuditLines) -> Value {
        harness.ends_settled().await;
        let ends = lines.responses("function-end");
        assert_eq!(ends.len(), 1, "{ends:?}");
        ends[0].clone()
    }

    /// Two swaps that got the token, one refused on the live pass, for the
    /// pass's end to count.
    async fn three_swaps(harness: &Harness, pass: &str) {
        let target = "/pass/products/permits/records";
        for _ in 0..2 {
            assert_eq!(harness.swap(pass, target).await.status, StatusCode::OK);
        }
        let bearer = format!("Bearer {pass}");
        let refused = harness
            .door("GET", target, &[("authorization", &bearer)])
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_swap_record_names_the_door_the_module_and_the_route_value() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let call_id = harness.checker.passes().find(&pass).expect("live").call_id;
        let digest = "0123456789abcdef".repeat(4);
        let bearer = format!("Bearer {pass}");
        let reply = harness
            .door(
                "GET",
                "/pass/products/permits/records/bn-20261?name=query-canary",
                &[
                    ("authorization", &bearer),
                    ("registry-function-authority", "caller"),
                    ("registry-declaration-digest", DECLARATION),
                    ("registry-bundle-digest", &digest),
                ],
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        // A write, a bundle digest of another shape, and the product's own
        // path.
        let upper = digest.to_uppercase();
        let prefixed = format!("sha256:{digest}");
        for (method, target, sent) in [
            (
                "POST",
                "/pass/products/permits/v1/proposals/a1b2c3/review-context",
                prefixed.as_str(),
            ),
            ("HEAD", "/pass/products/permits", upper.as_str()),
        ] {
            let reply = harness
                .door(
                    method,
                    target,
                    &[
                        ("authorization", &bearer),
                        ("registry-function-authority", "caller"),
                        ("registry-declaration-digest", DECLARATION),
                        ("registry-bundle-digest", sent),
                    ],
                )
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{method} {target}");
        }
        let swaps = lines.responses("function-swap");
        assert_eq!(swaps.len(), 3, "{swaps:?}");
        let mut first = swaps[0].clone();
        let object = first.as_object_mut().expect("record");
        assert!(object.remove("clientPseudonym").is_some());
        assert!(object.remove("principalPseudonym").is_some());
        assert_eq!(
            first,
            json!({
                "event": "session", "action": "function-swap", "outcome": "ok",
                "signIn": "citizen", "function": "renew", "callId": call_id,
                "door": "pass", "callerKind": "person", "authority": "caller",
                "module": "breg", "product": "breg", "route": "/records/{id}",
                "methodClass": "read", "bundleDigest": digest,
            })
        );
        assert_eq!(swaps[1]["methodClass"], "write");
        assert_eq!(swaps[1]["route"], "/v1/proposals/{id}/review-context");
        assert!(swaps[1].get("bundleDigest").is_none());
        assert_eq!(swaps[2]["methodClass"], "read");
        assert_eq!(swaps[2]["route"], "/");
        assert!(swaps[2].get("bundleDigest").is_none());
    }

    /// Every refusal of a swap on a live pass writes one response entry with
    /// its outcome and reason; a pass that is not live writes none.
    #[tokio::test]
    async fn each_refused_swap_on_a_live_pass_is_journaled_once() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        // A product the pass does not reach, then one whose module no longer
        // admits the kind, as a pass minted before a change of the file
        // could.
        let reply = harness.swap(&pass, "/pass/products/casework/tasks").await;
        assert_eq!(reply.code(), "session.refused");
        let forged = harness
            .checker
            .passes()
            .mint(PassGrant {
                holder: PassHolder::Person {
                    session: SessionKey::of_cookie("a"),
                    kind: "citizen".to_owned(),
                    principal: "person-pseudonym".to_owned(),
                },
                function: "renew".to_owned(),
                as_caller: vec![PassProduct {
                    product: "casework".to_owned(),
                    module: "casework".to_owned(),
                }],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
            })
            .expect("minted");
        let reply = harness
            .swap(forged.expose(), "/pass/products/casework/tasks")
            .await;
        assert_eq!(reply.code(), "session.refused");
        let refused = lines.responses("function-swap");
        assert_eq!(refused.len(), 2, "{refused:?}");
        for record in &refused {
            assert_eq!(record["outcome"], "refused", "{record}");
            assert_eq!(record["reason"], "refused", "{record}");
            assert_eq!(record["route"], "/tasks", "{record}");
        }
        assert!(refused[0].get("module").is_none(), "{}", refused[0]);
        assert!(refused[0].get("product").is_none(), "{}", refused[0]);
        assert_eq!(refused[1]["module"], "casework");
        assert_eq!(refused[1]["product"], "casework");
        assert_eq!(refused[1]["principalPseudonym"], "person-pseudonym");

        // A refusal the journal cannot record is unavailable.
        lines.fail();
        let reply = harness.swap(&pass, "/pass/products/casework/tasks").await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.code(), "session.unavailable");
        assert_eq!(reply.authorization(), None);
    }

    /// Readiness stays 200 on both listeners and names the journal's state
    /// in its body, so a journal fault shows without taking the gateway out;
    /// health says nothing of it.
    #[tokio::test]
    async fn readiness_names_the_journal_and_health_is_unaffected() {
        async fn probe(harness: &Harness, ready: bool) {
            let check = harness.call("GET", "/readyz", &[]).await;
            let pass = harness.door("GET", "/readyz", &[]).await;
            for reply in [check, pass] {
                assert_eq!(reply.status, StatusCode::OK);
                assert_eq!(reply.header("content-type"), Some("application/json"));
                assert_eq!(reply.header("cache-control"), Some("no-store"));
                let body: Value = serde_json::from_slice(&reply.body).expect("json");
                let journal = if ready { "ready" } else { "unavailable" };
                assert_eq!(body, serde_json::json!({"ready": true, "journal": journal}));
            }
            for reply in [
                harness.call("GET", "/healthz", &[]).await,
                harness.door("GET", "/healthz", &[]).await,
            ] {
                assert_eq!(reply.status, StatusCode::OK);
                assert!(reply.body.is_empty());
            }
        }
        let lines = AuditLines::default();
        let harness = harness(&lines);
        probe(&harness, true).await;
        let (pass, _) = harness.pass_for("citizen").await;
        lines.fail();
        // While the journal is down every audited call is refused.
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.code(), "session.unavailable");
        let cookie = harness.sign_in("citizen");
        let reply = harness.function(&cookie, "POST").await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        probe(&harness, false).await;
    }

    /// A swap names the declaration its bundle was built from. A digest
    /// other than the runtime file's, or none, is refused as a mismatch,
    /// and journaled on the live pass.
    #[tokio::test]
    async fn a_swap_from_another_declaration_is_refused_as_a_mismatch() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let bearer = format!("Bearer {pass}");
        let target = "/pass/products/permits/records";
        let other = "e".repeat(64);
        let prefixed = format!("sha256:{DECLARATION}");
        let upper = DECLARATION.to_uppercase();
        let authority = ("registry-function-authority", "caller");
        let digest = "registry-declaration-digest";
        let cases: [&[(&str, &str)]; 5] = [
            &[("authorization", &bearer), authority, (digest, &other)],
            &[("authorization", &bearer), authority, (digest, &prefixed)],
            &[("authorization", &bearer), authority, (digest, &upper)],
            &[
                ("authorization", &bearer),
                authority,
                (digest, DECLARATION),
                (digest, DECLARATION),
            ],
            &[("authorization", &bearer), authority],
        ];
        for headers in cases {
            let reply = harness.door("GET", target, headers).await;
            assert_eq!(reply.status, StatusCode::CONFLICT, "{headers:?}");
            assert_eq!(reply.code(), "session.declaration-mismatch", "{headers:?}");
            assert_eq!(reply.authorization(), None, "{headers:?}");
            assert_eq!(
                reply.header(ANSWER_MARKER_HEADER),
                Some(ANSWER_MARKER_VALUE),
                "{headers:?}"
            );
        }
        let refused = lines.responses("function-swap");
        assert_eq!(refused.len(), cases.len(), "{refused:?}");
        for record in &refused {
            assert_eq!(record["outcome"], "refused", "{record}");
            assert_eq!(record["reason"], "declaration-mismatch", "{record}");
        }
        // The digest the runtime file holds, in bare hex, is let through.
        let reply = harness.swap(&pass, target).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.authorization().is_some());
    }

    /// A pass the host gave back ends as released at its deadline, counting
    /// the swaps presented after the release, with the status and the
    /// bundle digest the release sent.
    #[tokio::test]
    async fn a_released_pass_ends_once_with_its_swaps_and_status() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let call_id = harness.checker.passes().find(&pass).expect("live").call_id;
        three_swaps(&harness, &pass).await;
        let digest = "f".repeat(64);
        let released = harness
            .release(
                &pass,
                &[
                    ("registry-function-status", "201"),
                    ("registry-bundle-digest", &digest),
                ],
            )
            .await;
        assert_eq!(released.status, StatusCode::NO_CONTENT);
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.code(), "session.call-ended");
        harness.ends_settled().await;
        assert!(lines.responses("function-end").is_empty());
        // The released pass holds no slot, and no swap entry was written
        // for the swap after the release.
        assert_eq!(harness.checker.passes().live(), 0);
        assert_eq!(lines.responses("function-swap").len(), 3);

        harness.clock.advance(Duration::from_secs(10));
        harness.store.reap();
        let mut end = the_end(&harness, &lines).await;
        let object = end.as_object_mut().expect("record");
        assert!(object.remove("clientPseudonym").is_some());
        assert!(object.remove("principalPseudonym").is_some());
        assert_eq!(
            end,
            json!({
                "event": "session", "action": "function-end", "outcome": "ok",
                "signIn": "citizen", "function": "renew", "callId": call_id,
                "door": "cookie", "callerKind": "person", "ended": "released",
                "swaps": {"breg": {"ok": 2, "refused": 2}}, "status": 201,
                "bundleDigest": digest,
            })
        );
        // Nothing ends it again.
        harness.swap(&pass, "/pass/products/permits/records").await;
        harness.store.reap();
        harness
            .checker
            .live_calls()
            .end_all(Duration::from_secs(5))
            .await;
        the_end(&harness, &lines).await;
    }

    /// A status that is not three digits of an HTTP status is not recorded.
    #[tokio::test]
    async fn a_release_status_is_three_digits_of_an_http_status() {
        for (sent, recorded) in [
            ("204", json!(204)),
            ("599", json!(599)),
            ("600", Value::Null),
            ("099", Value::Null),
            ("20", Value::Null),
            ("2001", Value::Null),
            ("+20", Value::Null),
            ("ok", Value::Null),
        ] {
            let lines = AuditLines::default();
            let harness = harness(&lines);
            let (pass, _) = harness.pass_for("citizen").await;
            harness
                .release(&pass, &[("registry-function-status", sent)])
                .await;
            harness.clock.advance(Duration::from_secs(10));
            harness.store.reap();
            let end = the_end(&harness, &lines).await;
            assert_eq!(end["ended"], "released", "{sent}");
            assert_eq!(
                end.get("status").cloned().unwrap_or(Value::Null),
                recorded,
                "{sent}"
            );
        }
    }

    /// A pass that reaches its deadline ends as such, found on a swap or by
    /// the sweep, and the swap that found it is counted.
    #[tokio::test]
    async fn a_pass_past_its_deadline_ends_once_on_lookup_or_on_the_sweep() {
        for on_lookup in [true, false] {
            let lines = AuditLines::default();
            let harness = harness(&lines);
            let (pass, _) = harness.pass_for("citizen").await;
            three_swaps(&harness, &pass).await;
            harness.clock.advance(Duration::from_secs(10));
            let refused = if on_lookup {
                let reply = harness.swap(&pass, "/pass/products/permits/records").await;
                assert_eq!(reply.code(), "session.call-ended");
                2
            } else {
                harness.store.reap();
                1
            };
            let end = the_end(&harness, &lines).await;
            assert_eq!(end["ended"], "deadline", "on lookup: {on_lookup}");
            assert_eq!(
                end["swaps"],
                json!({"breg": {"ok": 2, "refused": refused}}),
                "on lookup: {on_lookup}"
            );
            assert!(end.get("status").is_none());
            harness.swap(&pass, "/pass/products/permits/records").await;
            harness.store.reap();
            the_end(&harness, &lines).await;
        }
    }

    /// A pass whose session ends while it is live ends as session-ended at
    /// its deadline, counting the swaps presented after the session ended.
    #[tokio::test]
    async fn a_pass_of_a_session_that_ended_ends_as_session_ended() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        three_swaps(&harness, &pass).await;
        harness
            .store
            .remove(&SessionKey::of_cookie(&cookie))
            .expect("signed out");
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.code(), "session.expired");
        // A release after the session ended does not change why it ended.
        harness
            .release(&pass, &[("registry-function-status", "200")])
            .await;
        harness.clock.advance(Duration::from_secs(10));
        harness.store.reap();
        let end = the_end(&harness, &lines).await;
        assert_eq!(end["ended"], "session-ended");
        assert_eq!(end["swaps"], json!({"breg": {"ok": 2, "refused": 2}}));
        assert!(end.get("status").is_none());
        assert_eq!(lines.responses("function-swap").len(), 3);
    }

    /// A stopping service ends each pass it still holds: a live one as
    /// stopped, a released one as released, each once.
    #[tokio::test]
    async fn a_stopping_service_ends_every_pass_it_holds_once() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (live, _) = harness.pass_for("citizen").await;
        let (released, _) = harness.pass_for("citizen").await;
        three_swaps(&harness, &live).await;
        harness.release(&released, &[]).await;
        let calls = harness.checker.live_calls();
        calls.end_all(Duration::from_secs(5)).await;
        let ends = lines.responses("function-end");
        assert_eq!(ends.len(), 2, "{ends:?}");
        let ended: std::collections::BTreeMap<String, Value> = ends
            .iter()
            .map(|end| {
                (
                    end["ended"].as_str().expect("ended").to_owned(),
                    end.clone(),
                )
            })
            .collect();
        assert_eq!(
            ended["stopped"]["swaps"],
            json!({"breg": {"ok": 2, "refused": 1}})
        );
        assert_eq!(
            ended["released"]["swaps"],
            json!({"breg": {"ok": 0, "refused": 0}})
        );
        assert_eq!(harness.checker.passes().live(), 0);
        calls.end_all(Duration::from_secs(5)).await;
        harness.store.reap();
        assert_eq!(lines.responses("function-end").len(), 2);
    }

    /// The end of a pass is not awaited: a journal that refuses it leaves
    /// the call that let it go unaffected, and is logged.
    #[tokio::test]
    async fn an_end_the_journal_refuses_is_logged() {
        captured_logs();
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        lines.fail();
        harness.clock.advance(Duration::from_secs(10));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.code(), "session.call-ended");
        harness.ends_settled().await;
        assert!(lines.responses("function-end").is_empty());
        assert!(captured_logs().contains("the end of a function call could not be audited"));
    }

    #[tokio::test]
    async fn a_live_pass_is_swapped_for_the_persons_token_to_a_declared_module() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        let reply = harness
            .swap(&pass, "/pass/products/permits/records?name=query-canary")
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.authorization(), Some(harness.bearer(&cookie, PERSON)));
        assert_eq!(
            reply.header("x-envoy-auth-headers-to-remove"),
            Some(
                "cookie,registry-function-authority,\
                 registry-declaration-digest,registry-bundle-digest"
            )
        );
        // The swap carries the call's own trace id, in place of any the host
        // sent.
        let grant_id = &lines.text();
        let trace = reply.header("traceparent").expect("traceparent");
        let parts: Vec<&str> = trace.split('-').collect();
        assert_eq!(parts.len(), 4, "{trace}");
        assert_eq!((parts[0], parts[3]), ("00", "01"));
        assert!(
            grant_id.contains(&format!("\"callId\":\"{}\"", parts[1])),
            "{trace}"
        );
        assert_eq!(parts[2].len(), 16);
        // A refused swap, a record id, a release and the pass's end.
        let bearer = format!("Bearer {pass}");
        harness
            .door(
                "POST",
                "/pass/products/permits/records/bn-20261?id=record-canary",
                &[("authorization", &bearer)],
            )
            .await;
        harness
            .swap(&pass, "/pass/products/permits/records/a1b2c3/history")
            .await;
        harness
            .release(&pass, &[("registry-function-status", "200")])
            .await;
        harness.swap(&pass, "/pass/products/permits/bn-20261").await;
        harness.clock.advance(Duration::from_secs(10));
        harness.store.reap();
        harness.ends_settled().await;
        let audit = lines.text();
        assert!(audit.contains("\"action\":\"function-swap\""), "{audit}");
        assert!(audit.contains("\"action\":\"function-end\""), "{audit}");
        assert!(audit.contains("\"module\":\"breg\""), "{audit}");
        let token = reply.authorization().expect("a token");
        for secret in [
            pass.as_str(),
            &pass[pass.len() - 43..],
            &cookie,
            token.to_str().expect("ascii"),
            "query-canary",
            "record-canary",
            "bn-20261",
            "a1b2c3",
            "?",
            "/api/registry",
            "/products",
            "permits",
            "access-",
            "subject-",
        ] {
            assert!(!audit.contains(secret), "the audit carries {secret}");
        }
    }

    #[tokio::test]
    async fn a_pass_reaches_only_its_products_never_a_module_path_a_page_or_a_function() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        // Declared but its module is not open to a citizen, undeclared, a
        // module's own public path, and every path outside /products/.
        for target in [
            "/pass/products/casework/tasks",
            "/pass/products/documents/x",
            "/pass/products/breg/records",
            "/pass/products/registry/records",
            "/pass/api/registry/records",
            "/pass/api/casework/tasks",
            "/pass/apply/",
            "/pass/api/functions/renew",
            "/pass/session/me",
            "/pass/api/nowhere",
            "/pass/products",
            "/pass/products/",
            "/pass/productsx/permits/records",
            "/pass/products/permits/../casework/tasks",
            "/pass/products/x/../y",
            "/pass/products/permits/./records",
            "/pass/products//permits/records",
            "/check/products/permits/records",
            "/products/permits/records",
        ] {
            let reply = harness.swap(&pass, target).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{target}");
            assert_eq!(reply.code(), "session.refused", "{target}");
            assert_eq!(reply.authorization(), None, "{target}");
        }
        // The product's own path, and the paths below it.
        for target in ["/pass/products/permits", "/pass/products/permits/"] {
            let reply = harness.swap(&pass, target).await;
            assert_eq!(reply.status, StatusCode::OK, "{target}");
            assert_eq!(
                reply.authorization(),
                Some(harness.bearer(&cookie, PERSON)),
                "{target}"
            );
        }
        let (staff, staff_cookie) = harness.pass_for("staff").await;
        let reply = harness.swap(&staff, "/pass/products/casework/tasks").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            reply.authorization(),
            Some(harness.bearer(&staff_cookie, CASEWORK))
        );
        // The swap record names the module, not the product.
        let audit = lines.text();
        assert!(audit.contains("\"module\":\"casework\""), "{audit}");
    }

    /// A pass minted for a kind keeps only the products whose module admits
    /// it, and the door asks the module again on each swap.
    #[tokio::test]
    async fn a_product_whose_module_does_not_admit_the_kind_is_refused() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let grant = harness.checker.passes().find(&pass).expect("live");
        assert_eq!(grant.module_of("casework"), None);
        assert_eq!(grant.module_of("permits"), Some("breg"));
        // A grant that names a module the kind may not call, as a pass minted
        // before a change of the file could.
        let forged = harness
            .checker
            .passes()
            .mint(PassGrant {
                holder: PassHolder::Person {
                    session: SessionKey::of_cookie("a"),
                    kind: "citizen".to_owned(),
                    principal: "person-pseudonym".to_owned(),
                },
                function: "renew".to_owned(),
                as_caller: vec![PassProduct {
                    product: "casework".to_owned(),
                    module: "casework".to_owned(),
                }],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
            })
            .expect("minted");
        let reply = harness
            .swap(forged.expose(), "/pass/products/casework/tasks")
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.code(), "session.refused");
        assert_eq!(reply.authorization(), None);
    }

    /// The binding names one authority that the function declared.
    #[tokio::test]
    async fn a_swap_needs_one_caller_authority() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let bearer = format!("Bearer {pass}");
        let target = "/pass/products/permits/records";
        let authority = "registry-function-authority";
        let cases: [&[(&str, &str)]; 6] = [
            &[("authorization", &bearer)],
            &[
                ("authorization", &bearer),
                (authority, "caller"),
                (authority, "caller"),
            ],
            &[("authorization", &bearer), (authority, "service")],
            &[("authorization", &bearer), (authority, "Caller")],
            &[("authorization", &bearer), (authority, "caller ")],
            &[("authorization", &bearer), (authority, "")],
        ];
        for (index, headers) in cases.into_iter().enumerate() {
            let reply = harness.door("GET", target, headers).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "case {index}");
            assert_eq!(reply.code(), "session.refused", "case {index}");
            assert!(reply.authorization().is_none(), "case {index}");
        }
        // Each refusal on the live pass is journaled once. The record names
        // an authority only when the binding named one the service knows.
        let refused = lines.responses("function-swap");
        assert_eq!(refused.len(), cases.len(), "{refused:?}");
        for record in &refused {
            assert_eq!(record["outcome"], "refused", "{record}");
            assert_eq!(record["reason"], "refused", "{record}");
            assert_eq!(record["module"], "breg", "{record}");
        }
        let named: Vec<&Value> = refused
            .iter()
            .filter_map(|record| record.get("authority"))
            .collect();
        assert_eq!(named, [&Value::from("service")]);
        // An ended pass says so whatever the authority, so the host learns
        // the call is over.
        let released = harness
            .door(
                "DELETE",
                "/pass/registry-call-pass",
                &[("authorization", &bearer)],
            )
            .await;
        assert_eq!(released.status, StatusCode::NO_CONTENT);
        let reply = harness
            .door("GET", target, &[("authorization", &bearer)])
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.code(), "session.call-ended");
    }

    #[tokio::test]
    async fn the_door_reads_one_bearer_pass_and_refuses_cookies_and_source_selection() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        let bearer = format!("Bearer {pass}");
        let session = harness.cookie_header(&cookie);
        let target = "/pass/products/permits/records";
        // Anything but one bearer of the pass's shape is no pass at all.
        let longer = format!("Bearer {pass}x");
        let not_a_pass: [&[(&str, &str)]; 7] = [
            &[],
            &[("authorization", &pass)],
            &[("authorization", &bearer), ("authorization", &bearer)],
            &[("authorization", "Bearer rcp_short")],
            &[("authorization", "Bearer access-token-canary")],
            &[("authorization", &longer)],
            &[("registry-call-pass", &pass)],
        ];
        for headers in not_a_pass {
            let reply = harness.door("GET", target, headers).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{headers:?}");
            assert_eq!(reply.code(), "session.refused", "{headers:?}");
            assert_eq!(reply.authorization(), None);
        }
        // A pass of this boot the table does not hold has ended; one of
        // another boot is from before a restart.
        let boot = &pass["rsp1_".len().."rsp1_".len() + 8];
        let secret = "A".repeat(43);
        let reply = harness.swap(&format!("rsp1_{boot}_{secret}"), target).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.code(), "session.call-ended");
        let other = if boot == "zzzzzzzz" {
            "yyyyyyyy"
        } else {
            "zzzzzzzz"
        };
        let reply = harness
            .swap(&format!("rsp1_{other}_{secret}"), target)
            .await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.code(), "session.restarted");
        assert_eq!(reply.header("retry-after"), Some("1"));
        assert_eq!(reply.header("registry-session-answer"), Some("1"));
        assert_eq!(reply.authorization(), None);
        // A session cookie alone, or beside the pass, is never a way in.
        for headers in [
            &[("cookie", session.as_str())][..],
            &[("authorization", &bearer), ("cookie", &session)],
            &[("authorization", &bearer), ("registry-source-profile", "x")],
        ] {
            let reply = harness.door("GET", target, headers).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{headers:?}");
            assert_eq!(reply.authorization(), None);
        }
    }

    #[tokio::test]
    async fn early_swap_refusals_are_audited_only_with_a_live_pass() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let (released, _) = harness.pass_for("citizen").await;
        let boot = pass
            .strip_prefix(crate::pass::PASS_PREFIX)
            .and_then(|pass| pass.split_once('_'))
            .expect("a boot id")
            .0;
        let unknown = format!(
            "{}{boot}_{}",
            crate::pass::PASS_PREFIX,
            crate::store::random_token().expect("random")
        );
        let _ = harness.checker.passes().release(&released);
        for (path, extra) in [
            ("/pass/api/registry", ("accept", "application/json")),
            ("/pass/products/permits/records", ("cookie", "irrelevant")),
            (
                "/pass/products/permits/records",
                ("registry-source-profile", "irrelevant"),
            ),
        ] {
            for authorization in [
                "Bearer non-pass".to_owned(),
                format!("Bearer {unknown}"),
                format!("Bearer {released}"),
                format!("Bearer {pass}"),
            ] {
                let reply = harness
                    .door("GET", path, &[("authorization", &authorization), extra])
                    .await;
                assert_eq!(reply.code(), "session.refused");
                assert_eq!(reply.authorization(), None);
            }
        }
        harness.clock.advance(Duration::from_secs(10));
        let expired = harness
            .door(
                "GET",
                "/pass/api/registry",
                &[("authorization", &format!("Bearer {pass}"))],
            )
            .await;
        assert_eq!(expired.code(), "session.refused");
        assert!(expired.authorization().is_none());
        let swaps = lines.responses("function-swap");
        assert_eq!(swaps.len(), 3);
        assert_eq!(lines.text().matches("\"reason\":\"refused\"").count(), 3);
    }

    #[tokio::test]
    async fn a_pass_stops_at_its_deadline() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        harness.clock.advance(Duration::from_millis(9_999));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::OK);
        harness.clock.advance(Duration::from_millis(1));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.code(), "session.call-ended");
        assert_eq!(reply.authorization(), None);
    }

    /// A swap is the host's use of the session, not the person's: only the
    /// person's own calls keep the session from going idle.
    #[tokio::test]
    async fn a_swap_does_not_keep_a_session_from_going_idle() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let idle = harness.config.session.idle_lifetime_seconds();
        let (pass, cookie) = harness.pass_for("citizen").await;
        harness.clock.advance(Duration::from_secs(8));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::OK);
        harness.clock.advance(Duration::from_secs(idle - 8));
        assert!(
            harness
                .store
                .live(&SessionKey::of_cookie(&cookie))
                .is_none(),
            "idle since the page call"
        );
    }

    #[tokio::test]
    async fn a_pass_of_a_signed_out_session_is_refused() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        harness
            .store
            .remove(&SessionKey::of_cookie(&cookie))
            .expect("signed out");
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.code(), "session.expired");
        assert_eq!(reply.authorization(), None);
    }

    #[tokio::test]
    async fn a_pass_carries_a_renewed_token_and_none_after_a_refused_renewal() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let cookie = harness.sign_in_short("citizen", Duration::from_secs(10));
        let pass = harness.pass_of(&cookie).await;
        let before = harness.bearer(&cookie, PERSON);
        // At half the token's lifetime, inside the pass's deadline.
        harness.clock.advance(Duration::from_secs(5));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::OK);
        let renewed = reply.authorization().expect("a token");
        assert_eq!(harness.issuer.refresh_calls(), 1);
        assert_ne!(renewed, before);
        assert_eq!(renewed, harness.bearer(&cookie, PERSON));

        let cookie = harness.sign_in_short("citizen", Duration::from_secs(10));
        let pass = harness.pass_of(&cookie).await;
        let refresh = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        harness
            .issuer
            .revoke("citizen", &refresh)
            .await
            .expect("revoked");
        harness.clock.advance(Duration::from_secs(5));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.authorization(), None);
    }

    #[tokio::test]
    async fn a_swap_the_journal_cannot_record_carries_no_token() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        lines.fail();
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.authorization(), None);
    }

    #[tokio::test]
    async fn a_session_that_ends_takes_its_passes_with_it() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        let (kept, _) = harness.pass_for("citizen").await;
        harness
            .store
            .remove(&SessionKey::of_cookie(&cookie))
            .expect("signed out");
        assert_eq!(
            harness.checker.passes().lookup(&pass),
            crate::pass::Lookup::SessionEnded
        );
        assert!(harness.checker.passes().find(&kept).is_some());
    }

    /// A pass minted for a session that ended while the pass was being
    /// minted goes at the next sweep, not at its deadline.
    #[tokio::test]
    async fn the_sweep_takes_the_passes_of_sessions_that_are_gone() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (kept, _) = harness.pass_for("citizen").await;
        let orphan = harness
            .checker
            .passes()
            .mint(PassGrant {
                holder: PassHolder::Person {
                    session: SessionKey::of_cookie("gone"),
                    kind: "citizen".to_owned(),
                    principal: "person-pseudonym".to_owned(),
                },
                function: "renew".to_owned(),
                as_caller: vec![PassProduct {
                    product: "permits".to_owned(),
                    module: "breg".to_owned(),
                }],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
            })
            .expect("minted");
        harness.store.reap();
        assert_eq!(harness.checker.passes().find(orphan.expose()), None);
        assert!(harness.checker.passes().find(&kept).is_some());
    }

    /// The token leaves only if the pass and its session still live once a
    /// renewal is over.
    #[tokio::test]
    async fn a_pass_released_or_signed_out_during_a_renewal_carries_no_token() {
        for sign_out in [false, true] {
            let lines = AuditLines::default();
            let harness = harness(&lines);
            let cookie = harness.sign_in_short("citizen", Duration::from_secs(10));
            let pass = harness.pass_of(&cookie).await;
            harness.clock.advance(Duration::from_secs(5));
            harness.issuer.close_gate();
            let bearer = format!("Bearer {pass}");
            let (reply, ()) = tokio::join!(
                harness.swap(&pass, "/pass/products/permits/records"),
                async {
                    harness.issuer.refresh_started().await;
                    if sign_out {
                        harness
                            .store
                            .remove(&SessionKey::of_cookie(&cookie))
                            .expect("signed out");
                    } else {
                        let released = harness
                            .door(
                                "DELETE",
                                "/pass/registry-call-pass",
                                &[("authorization", &bearer)],
                            )
                            .await;
                        assert_eq!(released.status, StatusCode::NO_CONTENT);
                    }
                    harness.issuer.open_gate();
                }
            );
            let (status, code) = if sign_out {
                (StatusCode::UNAUTHORIZED, "session.expired")
            } else {
                (StatusCode::FORBIDDEN, "session.call-ended")
            };
            assert_eq!(reply.status, status, "sign out: {sign_out}");
            assert_eq!(reply.code(), code, "sign out: {sign_out}");
            assert_eq!(reply.authorization(), None, "sign out: {sign_out}");
            assert!(
                !lines.text().contains("function-swap"),
                "sign out: {sign_out}"
            );
        }
    }

    /// A journal that can no longer record refuses the swap before the
    /// issuer is asked to renew the token.
    #[tokio::test]
    async fn a_swap_the_journal_cannot_record_renews_nothing() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let cookie = harness.sign_in_short("citizen", Duration::from_secs(10));
        let pass = harness.pass_of(&cookie).await;
        lines.fail();
        let other = harness.sign_in("citizen");
        assert_eq!(
            harness.function(&other, "POST").await.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        harness.clock.advance(Duration::from_secs(5));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.authorization(), None);
        assert_eq!(harness.issuer.refresh_calls(), 0);
    }

    /// A swap the journal cannot record is refused; once the audit
    /// destination heals, the next swap is recorded and carries the token,
    /// with no restart.
    #[tokio::test]
    async fn a_swap_goes_ahead_again_once_the_journal_recovers() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions_reopening(&text(), &lines);
        let (pass, _) = harness.pass_for("citizen").await;
        lines.fail();
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.authorization(), None);

        lines.heal();
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.authorization().is_some());
        assert_eq!(
            lines.text().matches("\"action\":\"function-swap\"").count(),
            2,
            "one request and one response"
        );
    }

    #[tokio::test]
    async fn call_headers_print_neither_the_pass_nor_the_caller() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let pass = harness
            .checker
            .passes()
            .mint(PassGrant {
                holder: PassHolder::Person {
                    session: SessionKey::of_cookie("a"),
                    kind: "citizen".to_owned(),
                    principal: "person-pseudonym".to_owned(),
                },
                function: "renew".to_owned(),
                as_caller: vec![],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
            })
            .expect("minted");
        let value = pass.expose().to_owned();
        let headers = super::super::CallHeaders {
            pass,
            call_id: "call-id-shown".to_owned(),
            caller: "caller-canary".to_owned(),
            timeout_milliseconds: 7,
            traceparent: "trace-shown".to_owned(),
            machine: None,
            public: false,
        };
        let printed = format!("{headers:?}");
        assert!(printed.contains("call-id-shown"), "{printed}");
        assert!(printed.contains("trace-shown"), "{printed}");
        assert!(!printed.contains("caller-canary"), "{printed}");
        assert!(!printed.contains(&value[value.len() - 43..]), "{printed}");
    }

    /// A page call the gateway gives up on while its admission is being
    /// recorded leaves no pass behind.
    #[tokio::test]
    async fn a_call_dropped_while_it_is_recorded_leaves_no_pass() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let cookie = harness.sign_in("citizen");
        lines.hold();
        let dropped = tokio::time::timeout(
            Duration::from_millis(200),
            harness.function(&cookie, "POST"),
        )
        .await;
        assert!(dropped.is_err(), "the call was not held");
        assert_eq!(harness.checker.passes().live(), 0);
        lines.resume();
    }

    #[tokio::test]
    async fn a_host_releases_its_pass_early_with_a_delete() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let bearer = format!("Bearer {pass}");
        let release = "/pass/registry-call-pass";
        for method in ["GET", "POST", "PUT"] {
            let reply = harness
                .door(method, release, &[("authorization", &bearer)])
                .await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method}");
            assert_eq!(reply.code(), "session.refused", "{method}");
        }
        let forbidden: Vec<(&str, &str)> = serde_json::from_str(include_str!(
            "../../tests/fixtures/pass-release-forbidden-headers.json"
        ))
        .unwrap();
        for (header, value) in forbidden {
            let reply = harness.release(&pass, &[(header, value)]).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{header}");
            assert_eq!(reply.code(), "session.refused", "{header}");
            assert_eq!(reply.header("registry-session-answer"), Some("1"));
            assert_eq!(reply.header("cache-control"), Some("no-store"));
            let swap = harness.swap(&pass, "/pass/products/permits/records").await;
            assert_eq!(swap.status, StatusCode::OK, "{header}");
        }
        // Any pass of the right shape is answered 204: live, given back,
        // unknown, or of another boot.
        let secret = "A".repeat(43);
        for presented in [
            pass.clone(),
            pass.clone(),
            format!("rsp1_zzzzzzzz_{secret}"),
            format!("rsp1_yyyyyyyy_{secret}"),
        ] {
            let bearer = format!("Bearer {presented}");
            let reply = harness
                .door("DELETE", release, &[("authorization", &bearer)])
                .await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT);
            assert_eq!(reply.header("registry-session-answer"), Some("1"));
        }
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.code(), "session.call-ended");
        assert_eq!(harness.checker.passes().live(), 0);
        for headers in [
            &[][..],
            &[("authorization", "Bearer access-token-canary")],
            &[("authorization", &bearer), ("authorization", &bearer)],
        ] {
            let reply = harness.door("DELETE", release, headers).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{headers:?}");
            assert_eq!(reply.code(), "session.refused", "{headers:?}");
        }
    }

    #[tokio::test]
    async fn the_public_check_ignores_a_pass_and_has_no_pass_door() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let bearer = format!("Bearer {pass}");
        let reply = harness
            .call(
                "GET",
                "/check/api/registry/records",
                &[("authorization", &bearer)],
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.authorization(), None);
        let reply = harness
            .call(
                "GET",
                "/pass/products/permits/records",
                &[("authorization", &bearer)],
            )
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.authorization(), None);
    }

    #[tokio::test]
    async fn no_pass_door_log_line_carries_a_pass_a_token_or_a_path() {
        captured_logs();
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        let access = harness.bearer(&cookie, PERSON);
        harness
            .swap(&pass, "/pass/products/permits/path-canary?q=query-canary")
            .await;
        harness
            .swap(&pass, "/pass/products/casework/path-canary")
            .await;
        lines.fail();
        harness
            .swap(&pass, "/pass/products/permits/path-canary")
            .await;
        let text = captured_logs();
        assert!(text.contains("pass check"));
        for secret in [
            pass.as_str(),
            &pass[pass.len() - 43..],
            &cookie,
            "canary",
            access.to_str().expect("ascii"),
        ] {
            assert!(!text.contains(secret), "a log line carries a secret value");
        }
    }
}
