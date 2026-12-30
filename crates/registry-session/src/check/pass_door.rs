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

use std::sync::LazyLock;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use registry_platform_httputil::BearerToken;
use registry_platform_oidc::call_context::{
    ActingForContext, CallContextCall, CallContextCallerKind, CallContextDetails,
    CallContextFunction, CallContextPerson, CallContextService, CallContextSigningInput,
    SignedCallContext, ACTING_FOR_HEADER, MAX_CALL_CONTEXT_LIFETIME_SECS, TXN_TOKEN_HEADER,
};
use time::OffsetDateTime;
use tokio::time::Instant;

use super::{
    acting_for_header_value, clean_path, healthy, single_header, supports_direct_acting_for,
    txn_token_header_value, Checker, ContextSigningFailure, Decision,
};
use crate::config::{ModuleConfig, ModuleProduct, RELEASE_PATH};
use crate::grants::Grants;
use crate::journal::{Action, CallFacts, Outcome};
use crate::pass::{AnswerEnded, Lookup, PassGrant, PassHolder, Release};
use crate::store::{StoreError, View};
use crate::wire::{ProblemKind, ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE, TRACEPARENT_HEADER};
use crate::wire::{
    ANSWER_ENDED_HEADER, BUNDLE_DIGEST_HEADER, DECLARATION_DIGEST_HEADER,
    FUNCTION_AUTHORITY_HEADER, FUNCTION_STATUS_HEADER, PRODUCT_REFUSED_HEADER, PUBLIC_PASS_HEADER,
    SOURCE_PROFILE_HEADER,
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

static SIGNED_SWAP_REMOVE_HEADER: LazyLock<HeaderValue> =
    LazyLock::new(|| super::removal_header_value_excluding(SWAP_REMOVES, &[TXN_TOKEN_HEADER]));
static SIGNED_PARTY_SWAP_REMOVE_HEADER: LazyLock<HeaderValue> = LazyLock::new(|| {
    super::removal_header_value_excluding(SWAP_REMOVES, &[TXN_TOKEN_HEADER, ACTING_FOR_HEADER])
});
static PUBLIC_SWAP_REMOVE_HEADER: LazyLock<HeaderValue> =
    LazyLock::new(|| super::removal_header_value(PUBLIC_SWAP_REMOVES));

/// Per-call trace, signed `Txn-Token` context, and optional
/// `Registry-Acting-For` party header attached to a non-public swap.
struct SignedSwap {
    traceparent: String,
    context: SignedCallContext,
    party: Option<String>,
}

impl std::fmt::Debug for SignedSwap {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignedSwap")
            .field("traceparent", &self.traceparent)
            .field("context", &self.context)
            .field("party", &self.party.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What the door decided for one request.
#[derive(Debug)]
enum Answer {
    /// Refuse, or report the session: the check's own decisions.
    Decided(Decision),
    /// The selected bearer token for the module, with trace and signed context
    /// on non-public swaps and neither on public swaps. It holds the token
    /// itself, so no allow leaves the door without one.
    Swapped {
        token: BearerToken,
        signed: Option<SignedSwap>,
    },
    /// 204: the pass was given back.
    Released,
}

impl Answer {
    fn into_response(self) -> Response {
        match self {
            Self::Decided(decision) => decision.into_response(),
            Self::Swapped { token, signed } => {
                let mut response = Decision::Allow {
                    authorization: Some(token),
                }
                .into_response();
                let headers = response.headers_mut();
                // What the binding sent is for the door alone.
                if let Some(signed) = signed {
                    let removed = if signed.party.is_some() {
                        &*SIGNED_PARTY_SWAP_REMOVE_HEADER
                    } else {
                        &*SIGNED_SWAP_REMOVE_HEADER
                    };
                    super::set_removed_headers(headers, removed);
                    headers.insert(
                        HeaderName::from_static(TXN_TOKEN_HEADER),
                        txn_token_header_value(&signed.context),
                    );
                    if let Some(party) = &signed.party {
                        headers.insert(
                            HeaderName::from_static(ACTING_FOR_HEADER),
                            acting_for_header_value(party),
                        );
                    }
                    headers.insert(
                        HeaderName::from_static(TRACEPARENT_HEADER),
                        HeaderValue::from_str(&signed.traceparent)
                            .expect("a traceparent is hex and dashes"),
                    );
                } else {
                    super::set_removed_headers(headers, &PUBLIC_SWAP_REMOVE_HEADER);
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

/// Verified non-public swap facts handed into [`swapped`]: the pass grant,
/// the resolved product audience, and the `asService` role selected for this
/// swap (`None` for an `asCaller` swap).
///
/// Public passes stay outside this handoff path.
struct SwapHandoff<'a> {
    grant: &'a PassGrant,
    audience: &'a str,
    service_role: Option<&'a str>,
}

impl SwapHandoff<'_> {
    /// Validate that this handoff carries consistent verified non-public
    /// facts before releasing the selected bearer token.
    fn verify(&self) -> Result<CallContextCallerKind, &'static str> {
        let caller_kind = match &self.grant.holder {
            PassHolder::Person { kind, .. } if kind.is_empty() => {
                return Err("the person pass holder is missing its sign-in kind");
            }
            PassHolder::Person { .. } => CallContextCallerKind::Person,
            PassHolder::Service {
                client: _,
                client_id,
                role,
                ..
            } => {
                // `client` is the keyed audit pseudonym for the journal only;
                // verified identity comes from `client_id`.
                if client_id.trim().is_empty() {
                    return Err("the service pass holder is missing its verified client id");
                }
                if role.as_deref().is_some_and(str::is_empty) {
                    return Err("the service pass holder carries an empty caller role");
                }
                if self.service_role.is_none() {
                    return Err("a service pass holder cannot swap as caller");
                }
                CallContextCallerKind::Service
            }
            PassHolder::Webhook { event } => {
                if event.is_empty() {
                    return Err("the webhook pass holder is missing its event id");
                }
                if self.service_role.is_none() {
                    return Err("a webhook pass holder cannot swap as caller");
                }
                CallContextCallerKind::Service
            }
            PassHolder::Public { .. } => {
                return Err("public passes stay outside the per-call context path");
            }
        };
        if self.grant.call_id.is_empty() || self.grant.function.is_empty() {
            return Err("the pass grant is missing its call id or function");
        }
        if self.audience.is_empty() || self.audience.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err("the resolved product audience is invalid");
        }
        if let Some(role) = self.service_role {
            let declared = self
                .grant
                .as_service
                .as_ref()
                .map(|service| service.role.as_str());
            if role.is_empty() || declared != Some(role) {
                return Err("the selected service role does not match the pass grant");
            }
        }
        Ok(caller_kind)
    }
}

/// How a non-public swap carries any party snapshotted on its pass holder.
///
/// Decided once from the pass holder's admission snapshot, whether the swap
/// acts under `asService`, and the destination module's declared product.
/// Flow learns the person from the signed context of a service swap alone, so
/// that context names the party beside the person.
#[derive(Clone, Copy)]
enum SwapParty<'a> {
    /// No party in `tctx.actingFor`, headers, or swap journal.
    None,
    /// The caller acts for a party and the product does not learn it
    /// (`asService` to any product but `flow`). The swap journal says so.
    Omitted,
    /// Sign `tctx.actingFor` and record in swap journal like
    /// [`Self::SignedWithHeader`], without a header (`asService` to `flow`).
    Signed(&'a ActingForContext),
    /// Sign `tctx.actingFor`, record in swap journal (`ok` and linked
    /// `credentialWithheldFor`), and attach `Registry-Acting-For` (`asCaller`
    /// to `breg` or `documents`).
    SignedWithHeader(&'a ActingForContext),
}

impl<'a> SwapParty<'a> {
    fn decide(
        holder: &'a PassHolder,
        service_swap: bool,
        product: Option<ModuleProduct>,
    ) -> Result<Self, SwapRefusal> {
        let PassHolder::Person {
            acting_for: Some(acting_for),
            ..
        } = holder
        else {
            return Ok(Self::None);
        };
        if service_swap {
            Ok(match product {
                Some(ModuleProduct::Flow) => Self::Signed(acting_for),
                _ => Self::Omitted,
            })
        } else if supports_direct_acting_for(product) {
            Ok(Self::SignedWithHeader(acting_for))
        } else {
            Err(SwapRefusal::ACTING_FOR_UNSUPPORTED)
        }
    }

    const fn signed(self) -> Option<&'a ActingForContext> {
        match self {
            Self::None | Self::Omitted => None,
            Self::Signed(acting_for) | Self::SignedWithHeader(acting_for) => Some(acting_for),
        }
    }

    fn header_party(self) -> Option<&'a str> {
        match self {
            Self::SignedWithHeader(acting_for) => Some(acting_for.party.as_str()),
            Self::None | Self::Omitted | Self::Signed(_) => None,
        }
    }
}

/// The door's answer to a non-public swap the check allowed, with a fresh span
/// of the call's trace, its signed `Txn-Token` call context, and an optional
/// `Registry-Acting-For` party header. An allow without the selected bearer
/// token, or an inconsistent or public swap handoff, is the service's own
/// unavailable answer instead.
fn swapped(
    allowed: Decision,
    handoff: &SwapHandoff<'_>,
    context: SignedCallContext,
    party: Option<&str>,
) -> Answer {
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
    if let Err(reason) = handoff.verify() {
        tracing::error!(reason, "a pass swap was refused: invalid swap handoff");
        return Answer::Decided(Decision::Unavailable);
    }
    match super::random_hex(8) {
        Ok(span) => Answer::Swapped {
            token,
            signed: Some(SignedSwap {
                traceparent: format!("00-{}-{span}-01", handoff.grant.call_id),
                context,
                party: party.map(str::to_owned),
            }),
        },
        Err(error) => {
            tracing::error!(%error, "the operating system random source failed");
            Answer::Decided(Decision::Unavailable)
        }
    }
}

/// Compute `(iat, exp)` for a live non-public pass swap: floor `wall_now` for
/// `iat`, ceil `wall_now + remaining` to a whole second, and cap at
/// [`MAX_CALL_CONTEXT_LIFETIME_SECS`].
fn swap_context_times(wall_now: OffsetDateTime, remaining: Duration) -> Option<(i64, i64)> {
    const NANOS_PER_SECOND: u64 = 1_000_000_000;
    const _: () = assert!(MAX_CALL_CONTEXT_LIFETIME_SECS > 0);
    let max_lifetime = MAX_CALL_CONTEXT_LIFETIME_SECS.unsigned_abs();
    let sum_nanos = u64::from(wall_now.nanosecond()) + u64::from(remaining.subsec_nanos());
    let ceil_seconds = remaining
        .as_secs()
        .saturating_add(sum_nanos / NANOS_PER_SECOND)
        .saturating_add(u64::from(sum_nanos % NANOS_PER_SECOND > 0));
    let capped = ceil_seconds.min(max_lifetime);
    let iat = wall_now.unix_timestamp();
    let exp = iat.checked_add_unsigned(capped)?;
    Some((iat, exp))
}

/// Build the typed `Txn-Token` signing input from verified non-public swap
/// facts. `person_identity` supplies the live `(sign_in_issuer, subject)` for
/// a [`PassHolder::Person`] holder, and `acting_for` is the signed party
/// decided for this swap.
fn swap_signing_input(
    handoff: &SwapHandoff<'_>,
    function: CallContextFunction,
    person_identity: Option<(String, String)>,
    acting_for: Option<&ActingForContext>,
) -> Result<CallContextSigningInput, SwapRefusal> {
    let call = match &handoff.grant.holder {
        PassHolder::Person { kind, .. } => {
            let Some((sign_in_issuer, subject)) = person_identity else {
                return Err(SwapRefusal::EXPIRED);
            };
            CallContextCall::PersonFunction {
                person: CallContextPerson {
                    sign_in_issuer,
                    subject,
                    sign_in: kind.clone(),
                },
                function,
                service_role: handoff.service_role.map(str::to_owned),
                acting_for: acting_for.cloned(),
            }
        }
        PassHolder::Service {
            client: _,
            client_id,
            role,
        } => {
            let service = CallContextService::Machine {
                client: client_id.clone(),
                caller_role: role.clone(),
            };
            CallContextCall::ServiceFunction {
                service,
                function,
                service_role: handoff.service_role.map(str::to_owned),
            }
        }
        // The source identity an inline delivery is signed as: the
        // function itself, never the provider's own name.
        PassHolder::Webhook { event } => CallContextCall::ServiceFunction {
            service: CallContextService::InlineWebhook {
                subject: format!(
                    "urn:registry:service:{}:function:{}",
                    function.service, function.function
                ),
                event_id: event.clone(),
            },
            function,
            service_role: handoff.service_role.map(str::to_owned),
        },
        PassHolder::Public { .. } => {
            tracing::error!("a pass swap was refused: invalid swap handoff");
            return Err(SwapRefusal::UNAVAILABLE);
        }
    };
    Ok(CallContextSigningInput {
        call_id: handoff.grant.call_id.clone(),
        audience: handoff.audience.to_owned(),
        call,
    })
}

/// What Flow reads beside the shared context: an identifier fresh for each
/// context, so one context starts one case, whether the person signed in at an
/// external identity provider, and the issuer of their product tokens, which is
/// `issuer` after such a sign-in. Other products get none of them.
fn swap_details(
    product: Option<ModuleProduct>,
    live: Option<&View>,
    issuer: &str,
) -> Result<CallContextDetails, SwapRefusal> {
    if !matches!(product, Some(ModuleProduct::Flow)) {
        return Ok(CallContextDetails::default());
    }
    let context_id = super::random_hex(16).map_err(|error| {
        tracing::error!(%error, "the operating system random source failed");
        SwapRefusal::UNAVAILABLE
    })?;
    Ok(CallContextDetails {
        context_id: Some(context_id),
        sign_in_external: live.map(|live| live.external),
        product_issuer: live.map(|live| {
            if live.external {
                issuer.to_owned()
            } else {
                live.issuer.clone()
            }
        }),
    })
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
        // A host holds no cookie, selects no source, and never supplies
        // Session's party or call-context headers: a request carrying any of
        // them did not come from a function's host as it should.
        let forbidden_headers = headers.contains_key(header::COOKIE)
            || headers.contains_key(SOURCE_PROFILE_HEADER)
            || super::has_forbidden_call_context_header(headers);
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
                    answer_ended: single_header(headers, ANSWER_ENDED_HEADER)
                        .ok()
                        .flatten()
                        .and_then(AnswerEnded::parse),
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
        let live = match self.inner.store.read(session, false).await {
            Ok(Some(live)) => live,
            Ok(None) => return (Answer::Decided(Decision::Expired), Counted::Refused),
            Err(StoreError::Unavailable) => {
                return self
                    .refuse_swap(grant, facts, SwapRefusal::UNAVAILABLE)
                    .await;
            }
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
        let Some(audience) = self.inner.config.module_audience(module) else {
            return self.refuse_swap(grant, facts, refused).await;
        };
        let decision = self.module_call(module, session, &live, deadline).await;
        match decision {
            Decision::Allow { .. } => {}
            Decision::Refused => return self.refuse_swap(grant, facts, refused).await,
            Decision::Unavailable => {
                return self
                    .refuse_swap(grant, facts, SwapRefusal::UNAVAILABLE)
                    .await;
            }
            // A renewal the issuer refused ended the session.
            other => return (Answer::Decided(other), Counted::Refused),
        }
        // A renewal can take a while: the pass may have been released
        // meanwhile. Its session was read again after any renewal.
        match self.inner.passes.lookup_swap(pass, product) {
            Lookup::Live(_) => {}
            Lookup::SessionEnded => return (Answer::Decided(Decision::Expired), Counted::Already),
            _ => return (Answer::Decided(Decision::CallEnded), Counted::Already),
        }
        let handoff = SwapHandoff {
            grant,
            audience,
            service_role: None,
        };
        self.record_swap(&handoff, Some(&live), module.product, pass, facts, decision)
            .await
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
        let (Some(service), Some(tokens), Some(audience), Some(journal)) = (
            &grant.as_service,
            &inner.service_tokens,
            inner.config.module_audience(module),
            &inner.journal,
        ) else {
            return self
                .refuse_swap(grant, facts, SwapRefusal::UNAVAILABLE)
                .await;
        };
        if !journal.ready().await {
            if !grant.holder.is_public() {
                tracing::error!("a service swap was refused: the audit journal is not ready");
            }
            return (Answer::Decided(Decision::Unavailable), Counted::Refused);
        }
        if let Err(refusal) = self.swap_liveness(grant, pass).await {
            return self.refuse_swap(grant, facts, refusal).await;
        }
        if let Err(error) = inner.passes.charge_service_call(pass).await {
            let refusal = match error {
                crate::pass::ServiceChargeError::Limited(retry_after) => SwapRefusal {
                    outcome: Outcome::Refused,
                    problem: ProblemKind::RateLimited,
                    answer: Decision::RateLimited { retry_after },
                },
                crate::pass::ServiceChargeError::Ended => SwapRefusal::CALL_ENDED,
                crate::pass::ServiceChargeError::Unavailable => SwapRefusal::UNAVAILABLE,
            };
            return self.refuse_swap(grant, facts, refusal).await;
        }
        let remaining = grant.deadline.saturating_duration_since(inner.passes.now());
        let deadline = deadline.min(Instant::now() + remaining);
        let Some(token) = tokens
            .token(&service.role, product, audience, journal, deadline)
            .await
        else {
            return self
                .refuse_swap(grant, facts, SwapRefusal::UNAVAILABLE)
                .await;
        };
        let live = match self.swap_liveness(grant, pass).await {
            Ok(live) => live,
            Err(refusal) => return self.refuse_swap(grant, facts, refusal).await,
        };
        if grant.holder.is_public() {
            return (
                Answer::Swapped {
                    token,
                    signed: None,
                },
                Counted::Ok,
            );
        }
        let handoff = SwapHandoff {
            grant,
            audience,
            service_role: Some(service.role.as_str()),
        };
        self.record_swap(
            &handoff,
            live.as_ref(),
            module.product,
            pass,
            facts,
            Decision::allow(Some(token)),
        )
        .await
    }

    /// Read the session of a person's pass, and check that the pass is still
    /// live. Answers the read, for a person's pass.
    async fn swap_liveness(
        &self,
        grant: &PassGrant,
        pass: &str,
    ) -> Result<Option<View>, SwapRefusal> {
        let live = match &grant.holder {
            PassHolder::Person { session, .. } => match self.inner.store.read(session, false).await
            {
                Ok(Some(live)) => Some(live),
                Ok(None) => return Err(SwapRefusal::EXPIRED),
                Err(StoreError::Unavailable) => return Err(SwapRefusal::UNAVAILABLE),
            },
            PassHolder::Service { .. } | PassHolder::Public { .. } | PassHolder::Webhook { .. } => {
                None
            }
        };
        if !matches!(self.inner.passes.lookup(pass), Lookup::Live(_)) {
            return Err(SwapRefusal::CALL_ENDED);
        }
        Ok(live)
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

    /// Sign the call context for a verified non-public swap using the injected
    /// clock and the selected bearer token without its `Bearer ` prefix. `live`
    /// is the read the swap decided on, for a person's pass.
    async fn sign_swap_context(
        &self,
        handoff: &SwapHandoff<'_>,
        live: Option<&View>,
        product: Option<ModuleProduct>,
        token: &BearerToken,
        acting_for: Option<&ActingForContext>,
    ) -> Result<SignedCallContext, SwapRefusal> {
        if let Err(reason) = handoff.verify() {
            tracing::error!(reason, "a pass swap was refused: invalid swap handoff");
            return Err(SwapRefusal::UNAVAILABLE);
        }
        let Some((service_id, declaration_digest)) =
            self.inner.config.functions.as_ref().and_then(|functions| {
                functions
                    .service_id
                    .as_ref()
                    .map(|service_id| (service_id.as_str(), functions.declaration_digest.as_str()))
            })
        else {
            tracing::error!("a pass swap was refused: missing function signing configuration");
            return Err(SwapRefusal::INTERNAL);
        };
        let function = CallContextFunction {
            function: handoff.grant.function.clone(),
            service: service_id.to_owned(),
            declaration_digest: declaration_digest.to_owned(),
        };
        let person_identity = match &handoff.grant.holder {
            PassHolder::Person { .. } => {
                live.map(|live| (live.issuer.clone(), live.subject.clone()))
            }
            PassHolder::Service { .. } | PassHolder::Public { .. } | PassHolder::Webhook { .. } => {
                None
            }
        };
        let input = swap_signing_input(handoff, function, person_identity, acting_for)?;
        let details = swap_details(product, live, self.inner.config.issuer.id.as_str())?;
        let clock = self.inner.store.clock();
        let wall_now = clock.wall_now();
        let mono_now = clock.now();
        let remaining = handoff.grant.deadline.saturating_duration_since(mono_now);
        if remaining.is_zero() {
            return Err(SwapRefusal::CALL_ENDED);
        }
        let Some((issued_at, expires_at)) = swap_context_times(wall_now, remaining) else {
            tracing::error!("a pass swap was refused: call context expiry overflowed");
            return Err(SwapRefusal::INTERNAL);
        };
        self.sign_call_context(
            "a pass swap was refused",
            (&input, &details),
            token,
            issued_at,
            expires_at,
        )
        .await
        .map_err(|failure| match failure {
            ContextSigningFailure::Unavailable => SwapRefusal::UNAVAILABLE,
            ContextSigningFailure::Internal => SwapRefusal::INTERNAL,
        })
    }

    /// Decide any signed party, sign the call context, record authorization
    /// before releasing the credential, then check that it still holds at
    /// release. An unsupported destination or signing refusal is recorded as a
    /// refused swap without party members before returning without a
    /// credential; a later liveness refusal refers to the authorization's
    /// audit correlation and preserves the same keyed party members. `live`
    /// is the read the swap decided on, for a person's pass.
    async fn record_swap(
        &self,
        handoff: &SwapHandoff<'_>,
        live: Option<&View>,
        product: Option<ModuleProduct>,
        pass: &str,
        facts: CallFacts,
        allowed: Decision,
    ) -> (Answer, Counted) {
        let Decision::Allow {
            authorization: Some(token),
        } = allowed
        else {
            if matches!(allowed, Decision::Allow { .. }) {
                tracing::error!("a pass swap was refused: the allow carried no token");
                return self
                    .refuse_swap(handoff.grant, facts, SwapRefusal::UNAVAILABLE)
                    .await;
            }
            return (Answer::Decided(allowed), Counted::Refused);
        };
        let party = match SwapParty::decide(
            &handoff.grant.holder,
            handoff.service_role.is_some(),
            product,
        ) {
            Ok(party) => party,
            Err(refusal) => return self.refuse_swap(handoff.grant, facts, refusal).await,
        };
        let context = match self
            .sign_swap_context(handoff, live, product, &token, party.signed())
            .await
        {
            Ok(context) => context,
            Err(refusal) => return self.refuse_swap(handoff.grant, facts, refusal).await,
        };
        let signed_facts = match party.signed() {
            Some(acting_for) => {
                let Some(journal) = &self.inner.journal else {
                    tracing::error!("a pass swap was refused: the service has no audit journal");
                    return (Answer::Decided(Decision::Unavailable), Counted::Refused);
                };
                match facts.acting_for(journal, acting_for) {
                    Ok(facts) => facts,
                    Err(_) => {
                        tracing::error!(
                            "a pass swap was refused: no acting-for reference could be derived"
                        );
                        return (Answer::Decided(Decision::Unavailable), Counted::Refused);
                    }
                }
            }
            None if matches!(party, SwapParty::Omitted) => facts.acting_for_omitted(),
            None => facts,
        };
        let Ok(authorization) = self
            .journal_swap(handoff.grant, signed_facts.clone(), Outcome::Ok, None)
            .await
        else {
            return (Answer::Decided(Decision::Unavailable), Counted::Refused);
        };
        if let Err(refusal) = self.swap_liveness(handoff.grant, pass).await {
            let _ = self
                .journal_swap(
                    handoff.grant,
                    signed_facts.credential_withheld_for(&authorization),
                    refusal.outcome,
                    Some(refusal.problem.suffix()),
                )
                .await; // journal_swap logs a failed write; the credential is already withheld.
            return (Answer::Decided(refusal.answer), Counted::Refused);
        }
        match swapped(
            Decision::allow(Some(token)),
            handoff,
            context,
            party.header_party(),
        ) {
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
    let mut facts = CallFacts::swap_for_holder(&grant.function, &grant.call_id, &grant.holder);
    if grant.holder.is_public() {
        return facts;
    }
    // Use the path below the product, as the gateway's access log does.
    let route = if rest.is_empty() { "/" } else { rest };
    facts = facts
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
    const EXPIRED: Self = Self {
        outcome: Outcome::Refused,
        problem: ProblemKind::Expired,
        answer: Decision::Expired,
    };
    const CALL_ENDED: Self = Self {
        outcome: Outcome::Refused,
        problem: ProblemKind::CallEnded,
        answer: Decision::CallEnded,
    };
    const UNAVAILABLE: Self = Self {
        outcome: Outcome::Unavailable,
        problem: ProblemKind::Unavailable,
        answer: Decision::Unavailable,
    };
    const INTERNAL: Self = Self {
        outcome: Outcome::Refused,
        problem: ProblemKind::Internal,
        answer: Decision::Internal,
    };
    const ACTING_FOR_UNSUPPORTED: Self = Self {
        outcome: Outcome::Refused,
        problem: ProblemKind::ActingForUnsupported,
        answer: Decision::ActingForUnsupported,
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

    use super::super::tests::{
        assert_allow_removes_context_headers, assert_call_journal_party, assert_problem,
        assert_signed_allow_context_headers, assert_signed_party_allow_context_headers,
        assert_unseen_caller_context_headers_overwritten_or_removed, captured_logs,
        direct_party_choice, expected_admission_party_reference, raw_bearer_of, reply,
        signed_swap_keys, signed_swap_keys_for, AuditLines, Harness, Reply, ADMISSION_AUDIT_KEY,
        DIRECT_PARTY, DOCUMENTS, PERSON,
    };
    use super::*;
    use crate::clock::Clock;
    use crate::pass::PassProduct;
    use crate::store::{at_once, random_token, Session, SessionKey};

    const CASEWORK: &str = "https://casework.example/api";

    /// The declaration digest the runtime file holds, as the binding sends
    /// it: bare hex.
    const DECLARATION: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    async fn sign_handoff_for_test(
        signer: &CallContextSigner,
        handoff: &SwapHandoff<'_>,
        bearer: &str,
    ) -> SignedCallContext {
        let function = CallContextFunction {
            function: handoff.grant.function.clone(),
            service: "permits".to_owned(),
            declaration_digest: format!("sha256:{DECLARATION}"),
        };
        let person_identity = matches!(handoff.grant.holder, PassHolder::Person { .. })
            .then(|| ("https://id.example".to_owned(), "subject-unit".to_owned()));
        let input = swap_signing_input(handoff, function, person_identity, None)
            .ok()
            .expect("valid test swap handoff");
        signer
            .sign_at(
                &input,
                bearer,
                SYNTHETIC_WALL_SECS,
                SYNTHETIC_WALL_SECS + 10,
            )
            .await
            .expect("signed test context")
    }

    /// No allow leaves the pass door without the person's token: an allow
    /// without one would send the pass itself on to the product.
    #[tokio::test]
    async fn every_allow_on_the_pass_door_carries_authorization() {
        let clock = crate::clock::ManualClock::new();
        let (signer, verifier) = signed_swap_keys();
        let grant = grant_for(&clock, person_holder("citizen"), None);
        let handoff = SwapHandoff {
            grant: &grant,
            audience: PERSON,
            service_role: None,
        };
        let token = registry_platform_httputil::BearerToken::new("token-value").expect("token");
        let signed = sign_handoff_for_test(&signer, &handoff, "token-value").await;
        let allowed = swapped(
            Decision::Allow {
                authorization: Some(token),
            },
            &handoff,
            signed.clone(),
            None,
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
        assert_signed_allow_context_headers(
            "swapped allow",
            response.headers(),
            ORDINARY_SWAP_UNRELATED_REMOVES,
        );
        let txn_token = response
            .headers()
            .get(TXN_TOKEN_HEADER)
            .and_then(|value| value.to_str().ok())
            .expect("ascii txn-token");
        verifier
            .verify_token_at(txn_token, PERSON, "token-value", SYNTHETIC_WALL_SECS)
            .expect("valid signed context");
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
            &handoff,
            signed.clone(),
            None,
        )
        .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().get(header::AUTHORIZATION).is_none());
        assert!(response.headers().get(TXN_TOKEN_HEADER).is_none());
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
        let response = swapped(Decision::Expired, &handoff, signed, None).into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(TXN_TOKEN_HEADER).is_none());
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
            self.swap_with_authority(pass, target, CALLER_AUTHORITY)
                .await
        }

        /// A swap as the binding sends it under the function's service authority.
        async fn service_swap(&self, pass: &str, target: &str) -> Reply {
            self.swap_with_authority(pass, target, SERVICE_AUTHORITY)
                .await
        }

        async fn swap_with_authority(&self, pass: &str, target: &str, authority: &str) -> Reply {
            let bearer = format!("Bearer {pass}");
            self.door(
                "GET",
                target,
                &[
                    ("authorization", &bearer),
                    (FUNCTION_AUTHORITY_HEADER, authority),
                    (DECLARATION_DIGEST_HEADER, DECLARATION),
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
                    acting_for: None,
                },
                function: "renew".to_owned(),
                as_caller: vec![PassProduct {
                    product: "casework".to_owned(),
                    module: "casework".to_owned(),
                }],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
                bound: harness.checker.passes().now() + Duration::from_secs(10),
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
                assert_eq!(
                    body,
                    serde_json::json!({"ready": true, "journal": journal, "store": "ready"})
                );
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

    /// Without its store the service can serve no request that needs a
    /// session, so readiness answers 503 on both listeners and names the
    /// store, and recovers when the store answers again.
    #[tokio::test]
    async fn readiness_is_unavailable_while_the_store_cannot_be_reached() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        harness.store.fail_every(true);
        for reply in [
            harness.call("GET", "/readyz", &[]).await,
            harness.door("GET", "/readyz", &[]).await,
        ] {
            assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(reply.header("cache-control"), Some("no-store"));
            let body: Value = serde_json::from_slice(&reply.body).expect("json");
            assert_eq!(
                body,
                serde_json::json!({"ready": false, "journal": "ready", "store": "unavailable"})
            );
        }
        assert_eq!(
            harness.call("GET", "/healthz", &[]).await.status,
            StatusCode::OK
        );
        // The carrier the listeners wear leaves readiness its own status,
        // for the probes that read it.
        let carried = harness.pass_router().layer(axum::middleware::map_response(
            crate::check::carry_server_error,
        ));
        let reply = harness.send(&carried, "GET", "/readyz", &[]).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.header(crate::wire::SESSION_STATUS_HEADER), None);
        harness.store.fail_every(false);
        for reply in [
            harness.call("GET", "/readyz", &[]).await,
            harness.door("GET", "/readyz", &[]).await,
        ] {
            assert_eq!(reply.status, StatusCode::OK);
        }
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
        harness.store.reap().await;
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
        harness.store.reap().await;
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
            harness.store.reap().await;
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
                harness.store.reap().await;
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
            harness.store.reap().await;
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
        harness.end(&cookie).expect("signed out");
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.code(), "session.expired");
        // A release after the session ended does not change why it ended.
        harness
            .release(&pass, &[("registry-function-status", "200")])
            .await;
        harness.clock.advance(Duration::from_secs(10));
        harness.store.reap().await;
        let end = the_end(&harness, &lines).await;
        assert_eq!(end["ended"], "session-ended");
        assert_eq!(end["swaps"], json!({"breg": {"ok": 2, "refused": 2}}));
        assert!(end.get("status").is_none());
        assert_eq!(lines.responses("function-swap").len(), 3);
    }

    /// The runtime file of [`harness`] with `renew` streaming: its pass
    /// works for 10 seconds, and Session holds the call for 32.
    fn stream_text() -> String {
        let callers = "signIns: [citizen, staff]\npages";
        let text = text();
        assert!(text.contains(callers));
        text.replace(
            callers,
            "signIns: [citizen, staff]\n      timeoutSeconds: 10\n      \
             stream: {idleSeconds: 5, maximumSeconds: 30}\npages",
        )
    }

    /// [`stream_text`] with `productCalls`: the pass works for 30 seconds.
    fn product_calls_text() -> String {
        let stream = "stream: {idleSeconds: 5, maximumSeconds: 30}";
        let text = stream_text();
        assert!(text.contains(stream));
        text.replace(
            stream,
            "stream: {idleSeconds: 5, maximumSeconds: 30, productCalls: true}",
        )
    }

    /// With `productCalls`, swaps work past `timeoutSeconds` until
    /// `maximumSeconds`. After it a swap is an ended call, counted as refused
    /// while Session holds the call, and not recorded once it lets it go.
    #[tokio::test]
    async fn swap_after_max_seconds_is_call_ended() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&product_calls_text(), &lines);
        let (pass, _) = harness.pass_for("citizen").await;
        harness.clock.advance(Duration::from_millis(29_999));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.authorization().is_some());

        harness.clock.advance(Duration::from_millis(1));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.code(), "session.call-ended");
        assert_eq!(reply.authorization(), None);
        harness.store.reap().await;
        harness.ends_settled().await;
        assert!(lines.responses("function-end").is_empty());

        harness.clock.advance(Duration::from_secs(2));
        harness.store.reap().await;
        let end = the_end(&harness, &lines).await;
        assert_eq!(end["ended"], "deadline");
        assert_eq!(end["swaps"], json!({"breg": {"ok": 1, "refused": 1}}));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.code(), "session.call-ended");
        assert_eq!(lines.responses("function-swap").len(), 1);
        assert_eq!(lines.responses("function-end").len(), 1);
    }

    /// A long pass still stops at once when its session ends.
    #[tokio::test]
    async fn long_pass_swap_after_session_end_is_session_expired() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&product_calls_text(), &lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        harness.clock.advance(Duration::from_secs(15));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::OK);
        harness.end(&cookie).expect("signed out");
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.code(), "session.expired");
        assert_eq!(reply.authorization(), None);
    }

    /// A swap after a stream's pass stopped working is refused as an ended
    /// call and counted, and nothing new is journaled for it. The call is
    /// held until its release, which is recorded and ends it at once.
    #[tokio::test]
    async fn swap_after_the_pass_deadline_is_call_ended_and_counted_refused() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&stream_text(), &lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let call_id = harness.checker.passes().find(&pass).expect("live").call_id;
        three_swaps(&harness, &pass).await;
        harness.clock.advance(Duration::from_secs(10));
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.code(), "session.call-ended");
        assert_eq!(reply.authorization(), None);
        harness.store.reap().await;
        harness.ends_settled().await;
        assert!(lines.responses("function-end").is_empty());
        assert_eq!(lines.responses("function-swap").len(), 3);
        assert_eq!(harness.checker.passes().live(), 1);

        let released = harness
            .release(
                &pass,
                &[
                    (FUNCTION_STATUS_HEADER, "200"),
                    (ANSWER_ENDED_HEADER, "idle"),
                ],
            )
            .await;
        assert_eq!(released.status, StatusCode::NO_CONTENT);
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
                "swaps": {"breg": {"ok": 2, "refused": 2}}, "status": 200,
                "answerEnded": "idle",
            })
        );
        assert_eq!(harness.checker.passes().live(), 0);
    }

    /// A stream the host never releases ends as `deadline` two seconds after
    /// its `maximumSeconds`, and a late release changes nothing.
    #[tokio::test]
    async fn an_unreleased_stream_call_ends_once_at_its_bound() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&stream_text(), &lines);
        let (pass, _) = harness.pass_for("citizen").await;
        harness.clock.advance(Duration::from_millis(31_999));
        harness.store.reap().await;
        harness.ends_settled().await;
        assert!(lines.responses("function-end").is_empty());
        harness.clock.advance(Duration::from_millis(1));
        harness.store.reap().await;
        let end = the_end(&harness, &lines).await;
        assert_eq!(end["ended"], "deadline");
        assert!(end.get("status").is_none());
        assert!(end.get("answerEnded").is_none());
        harness
            .release(
                &pass,
                &[
                    (FUNCTION_STATUS_HEADER, "200"),
                    (ANSWER_ENDED_HEADER, "max"),
                ],
            )
            .await;
        the_end(&harness, &lines).await;
    }

    /// Each value of the release's answer end is recorded, for a function
    /// that does not stream as for one that does.
    #[tokio::test]
    async fn function_end_names_how_the_answer_ended() {
        for value in [
            "completed",
            "timeout",
            "idle",
            "max",
            "caller-gone",
            "failed",
        ] {
            for text in [text(), stream_text()] {
                let lines = AuditLines::default();
                let harness = Harness::with_functions(&text, &lines);
                let (pass, _) = harness.pass_for("citizen").await;
                harness
                    .release(
                        &pass,
                        &[
                            (FUNCTION_STATUS_HEADER, "200"),
                            (ANSWER_ENDED_HEADER, value),
                        ],
                    )
                    .await;
                harness.clock.advance(Duration::from_secs(10));
                harness.store.reap().await;
                let end = the_end(&harness, &lines).await;
                assert_eq!(end["ended"], "released", "{value}");
                assert_eq!(end["answerEnded"], value);
            }
        }
    }

    /// A value outside the closed list, or one sent twice, is not recorded.
    #[tokio::test]
    async fn unknown_or_repeated_answer_ended_value_is_ignored() {
        let cases: [&[(&str, &str)]; 5] = [
            &[(ANSWER_ENDED_HEADER, "Completed")],
            &[(ANSWER_ENDED_HEADER, "cut")],
            &[(ANSWER_ENDED_HEADER, "")],
            &[(ANSWER_ENDED_HEADER, "idle"), (ANSWER_ENDED_HEADER, "idle")],
            &[(ANSWER_ENDED_HEADER, "idle"), (ANSWER_ENDED_HEADER, "max")],
        ];
        for sent in cases {
            let lines = AuditLines::default();
            let harness = harness(&lines);
            let (pass, _) = harness.pass_for("citizen").await;
            let mut headers = vec![(FUNCTION_STATUS_HEADER, "200")];
            headers.extend_from_slice(sent);
            harness.release(&pass, &headers).await;
            harness.clock.advance(Duration::from_secs(10));
            harness.store.reap().await;
            let end = the_end(&harness, &lines).await;
            assert_eq!(end["status"], 200, "{sent:?}");
            assert!(end.get("answerEnded").is_none(), "{sent:?}");
        }
    }

    /// A signed-out person's stream keeps its slot until the host releases
    /// it, and the release frees it at once without changing why it ended.
    #[tokio::test]
    async fn released_session_ended_call_frees_its_entry_and_stays_session_ended() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&stream_text(), &lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        harness.end(&cookie).expect("signed out");
        harness.clock.advance(Duration::from_secs(12));
        harness.store.reap().await;
        harness.ends_settled().await;
        assert!(lines.responses("function-end").is_empty());
        assert_eq!(harness.checker.passes().live(), 1);
        harness
            .release(
                &pass,
                &[
                    (FUNCTION_STATUS_HEADER, "200"),
                    (ANSWER_ENDED_HEADER, "completed"),
                ],
            )
            .await;
        let end = the_end(&harness, &lines).await;
        assert_eq!(end["ended"], "session-ended");
        assert!(end.get("status").is_none());
        assert!(end.get("answerEnded").is_none());
        assert_eq!(harness.checker.passes().live(), 0);
    }

    /// A public call counts as served only when its answer was not cut.
    #[tokio::test]
    async fn public_stream_cut_by_a_clock_counts_as_failed() {
        let lines = AuditLines::default();
        let callers = "      callers: {public: {}}\n";
        let runtime = crate::config::functions_tests::with_public_function();
        assert!(runtime.contains(callers));
        let runtime = runtime.replace(
            callers,
            &format!("{callers}      stream: {{maximumSeconds: 60}}\n"),
        );
        let harness = Harness::with_functions(&runtime, &lines);
        let releases: [&[(&str, &str)]; 8] = [
            &[(FUNCTION_STATUS_HEADER, "200")],
            &[
                (FUNCTION_STATUS_HEADER, "200"),
                (ANSWER_ENDED_HEADER, "completed"),
            ],
            &[
                (FUNCTION_STATUS_HEADER, "200"),
                (ANSWER_ENDED_HEADER, "caller-gone"),
            ],
            &[
                (FUNCTION_STATUS_HEADER, "302"),
                (ANSWER_ENDED_HEADER, "completed"),
            ],
            &[
                (FUNCTION_STATUS_HEADER, "200"),
                (ANSWER_ENDED_HEADER, "idle"),
            ],
            &[
                (FUNCTION_STATUS_HEADER, "200"),
                (ANSWER_ENDED_HEADER, "max"),
            ],
            &[
                (FUNCTION_STATUS_HEADER, "200"),
                (ANSWER_ENDED_HEADER, "failed"),
            ],
            &[
                (FUNCTION_STATUS_HEADER, "200"),
                (ANSWER_ENDED_HEADER, "timeout"),
            ],
        ];
        for headers in releases {
            let admitted = harness.call("GET", "/check/api/functions/renew", &[]).await;
            assert_eq!(admitted.status, StatusCode::OK);
            let pass = admitted.header("registry-call-pass").expect("public pass");
            assert_eq!(
                harness.release(pass, headers).await.status,
                StatusCode::NO_CONTENT
            );
        }
        harness.clock.advance(Duration::from_secs(60));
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
        let counts: Vec<(Value, Value)> = collected
            .iter()
            .map(|entry| {
                (
                    entry["record"]["outcome"].clone(),
                    entry["record"]["count"].clone(),
                )
            })
            .collect();
        assert_eq!(
            counts,
            [(json!("served"), json!(4)), (json!("failed"), json!(4))]
        );
    }

    /// `registry-call-timeout` is the time to the first byte, and a stream's
    /// call is held two seconds past its total.
    #[tokio::test]
    async fn call_timeout_header_is_the_first_byte_budget() {
        let lines = AuditLines::default();
        for (text, held) in [(text(), 10), (stream_text(), 32)] {
            let harness = Harness::with_functions(&text, &lines);
            let cookie = harness.sign_in("citizen");
            let admitted = harness.checker.passes().now();
            let reply = harness.function(&cookie, "POST").await;
            assert_eq!(reply.status, StatusCode::OK);
            assert_eq!(reply.header("registry-call-timeout"), Some("10000"));
            let pass = reply.header("registry-call-pass").expect("pass");
            let grant = harness.checker.passes().find(pass).expect("live");
            assert_eq!(grant.deadline, admitted + Duration::from_secs(10));
            assert_eq!(grant.bound, admitted + Duration::from_secs(held));
        }
        let callers = "      callers: {public: {}}\n";
        let public = crate::config::functions_tests::with_public_function().replace(
            callers,
            &format!("{callers}      timeoutSeconds: 5\n      stream: {{maximumSeconds: 60}}\n"),
        );
        let harness = Harness::with_functions(&public, &lines);
        let admitted = harness.checker.passes().now();
        let reply = harness.call("GET", "/check/api/functions/renew", &[]).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.header("registry-call-timeout"), Some("5000"));
        let pass = reply.header("registry-call-pass").expect("public pass");
        let grant = harness.checker.passes().find(pass).expect("live");
        assert_eq!(grant.deadline, admitted + Duration::from_secs(5));
        assert_eq!(grant.bound, admitted + Duration::from_secs(62));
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
        harness.store.reap().await;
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
        // Signed non-public swaps attach Txn-Token and remove both party headers.
        assert_signed_allow_context_headers(
            "signed caller pass swap",
            &reply.headers,
            ORDINARY_SWAP_UNRELATED_REMOVES,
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
        harness.store.reap().await;
        harness.ends_settled().await;
        let audit = lines.text();
        assert!(audit.contains("\"action\":\"function-swap\""), "{audit}");
        assert!(audit.contains("\"action\":\"function-end\""), "{audit}");
        assert!(audit.contains("\"module\":\"breg\""), "{audit}");
        let token = reply.authorization().expect("a token");
        let txn_token = reply.header(TXN_TOKEN_HEADER).expect("txn-token");
        for secret in [
            pass.as_str(),
            &pass[pass.len() - 43..],
            &cookie,
            token.to_str().expect("ascii"),
            txn_token,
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
                    acting_for: None,
                },
                function: "renew".to_owned(),
                as_caller: vec![PassProduct {
                    product: "casework".to_owned(),
                    module: "casework".to_owned(),
                }],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
                bound: harness.checker.passes().now() + Duration::from_secs(10),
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
                .read(&SessionKey::of_cookie(&cookie), true)
                .await
                .expect("store")
                .is_none(),
            "idle since the page call"
        );
    }

    #[tokio::test]
    async fn a_pass_of_a_signed_out_session_is_refused() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        harness.end(&cookie).expect("signed out");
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
        let refresh = harness.refresh_token(&cookie, PERSON);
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
        harness.end(&cookie).expect("signed out");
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
                    acting_for: None,
                },
                function: "renew".to_owned(),
                as_caller: vec![PassProduct {
                    product: "permits".to_owned(),
                    module: "breg".to_owned(),
                }],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
                bound: harness.checker.passes().now() + Duration::from_secs(10),
            })
            .expect("minted");
        harness.store.reap().await;
        assert_eq!(harness.checker.passes().find(orphan.expose()), None);
        assert!(harness.checker.passes().find(&kept).is_some());
    }

    /// A live pass of a person's session, minted outside a page call.
    fn person_grant(harness: &Harness, session: SessionKey) -> PassGrant {
        PassGrant {
            holder: PassHolder::Person {
                session,
                kind: "citizen".to_owned(),
                principal: "person-pseudonym".to_owned(),
                acting_for: None,
            },
            function: "renew".to_owned(),
            as_caller: vec![PassProduct {
                product: "permits".to_owned(),
                module: "breg".to_owned(),
            }],
            as_service: None,
            call_id: "call".to_owned(),
            deadline: harness.checker.passes().now() + Duration::from_secs(10),
            bound: harness.checker.passes().now() + Duration::from_secs(10),
        }
    }

    /// The reap names the sessions that are gone among those the pass table
    /// held when it asked. A session that signs in and gets a pass while the
    /// store answers is not among them, so its pass stays.
    #[tokio::test]
    async fn a_reap_ends_only_the_passes_of_sessions_named_gone() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (kept, _) = harness.pass_for("citizen").await;
        let orphan = harness
            .checker
            .passes()
            .mint(person_grant(&harness, SessionKey::of_cookie("gone")))
            .expect("minted");
        let newcomer = SessionKey::of_cookie("newcomer");
        let fresh_grant = person_grant(&harness, newcomer);
        let session = Session::new(
            "citizen".to_owned(),
            "https://id.example".to_owned(),
            "newcomer".to_owned(),
            serde_json::Map::new(),
            Vec::new(),
            harness.clock.now() + Duration::from_secs(3600),
        );
        let (store, passes) = (harness.store.clone(), harness.checker.passes().clone());
        let (minted_tx, minted_rx) = std::sync::mpsc::channel();
        harness.store.before_next_ended_among(move || {
            let _ = at_once(store.insert(&newcomer, session))
                .expect("store")
                .expect("room");
            let pass = passes.mint(fresh_grant).expect("minted");
            minted_tx.send(pass).expect("the test waits for the pass");
        });
        harness.store.reap().await;
        let fresh = minted_rx
            .try_recv()
            .expect("minted while the store answered");
        assert_eq!(harness.checker.passes().find(orphan.expose()), None);
        assert!(harness.checker.passes().find(&kept).is_some());
        assert!(
            harness.checker.passes().find(fresh.expose()).is_some(),
            "the pass of a session that signed in meanwhile stays"
        );
    }

    #[tokio::test]
    async fn a_reap_with_the_store_unavailable_still_ends_passes_past_their_deadline() {
        captured_logs();
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        harness.clock.advance(Duration::from_secs(10));
        harness.store.fail_every(true);
        assert_eq!(harness.store.reap().await, (0, 0));
        harness.store.fail_every(false);
        // The reap itself let the pass go: its end is written before any call
        // presents it again.
        harness.ends_settled().await;
        let ends = lines.responses("function-end");
        assert_eq!(ends.len(), 1, "the end of the pass is written: {ends:?}");
        assert_eq!(
            harness.checker.passes().lookup(&pass),
            crate::pass::Lookup::Ended
        );
        assert!(captured_logs().contains("the session store is unavailable"));
    }

    /// Section 8 of the store ruling: a store that cannot be reached answers
    /// `503 session.unavailable` at every door. A page route does not send
    /// the browser to sign in, and nothing answers as for an ended session.
    #[tokio::test]
    async fn every_door_answers_unavailable_when_the_store_fails() {
        let unavailable = |reply: &Reply, door: &str| {
            assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{door}");
            assert_eq!(reply.code(), "session.unavailable", "{door}");
            assert_eq!(reply.authorization(), None, "{door}");
            assert_eq!(reply.header("location"), None, "{door}");
        };

        // The check listener: a page route, a module check and a page
        // function admission.
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        let session = harness.cookie_header(&cookie);
        for (door, target) in [
            ("page route", "/check/apply/form"),
            ("module check", "/check/api/registry/records"),
        ] {
            let headers = [("cookie", session.as_str())];
            let answered = harness.call("GET", target, &headers).await;
            assert_eq!(answered.status, StatusCode::OK, "{door}");
            harness.store.fail_next();
            unavailable(&harness.call("GET", target, &headers).await, door);
        }
        harness.store.fail_next();
        let admission = harness.function(&cookie, "POST").await;
        unavailable(&admission, "function admission");
        assert_eq!(admission.header("registry-call-pass"), None);

        // The pass listener: the swap is journaled as unavailable.
        harness.store.fail_next();
        let swap = harness.swap(&pass, "/pass/products/permits/records").await;
        unavailable(&swap, "pass swap");
        let swaps = lines.responses("function-swap");
        let [refused] = swaps.as_slice() else {
            panic!("one refused swap: {swaps:?}");
        };
        assert_eq!(refused["outcome"], "unavailable");
        assert_eq!(refused["reason"], "unavailable");
        assert_eq!(
            harness
                .swap(&pass, "/pass/products/permits/records")
                .await
                .status,
            StatusCode::OK,
            "the pass still works once the store answers"
        );

        // The review listener: the source swap is audited as unavailable.
        let lines = AuditLines::default();
        let review = Harness::with_functions(
            include_str!("../../tests/gateway/runtime-review.yaml"),
            &lines,
        );
        let staff = review.sign_in("staff");
        let bearer = review.bearer(&staff, CASEWORK);
        let bearer = bearer.to_str().expect("bearer");
        let router = crate::check::review_router(review.checker.clone());
        let target = "/review/source/v1/registry?accessProfile=reviewer";
        let headers = [("authorization", bearer)];
        let answered = review.send(&router, "GET", target, &headers).await;
        assert_eq!(answered.status, StatusCode::OK);
        review.store.fail_next();
        unavailable(
            &review.send(&router, "GET", target, &headers).await,
            "review swap",
        );
        let swaps = lines.responses("source-swap");
        let [_allowed, failed] = swaps.as_slice() else {
            panic!("an allowed and a failed source swap: {swaps:?}");
        };
        assert_eq!(failed["outcome"], "unavailable");
        assert_eq!(failed["reason"], "unavailable");

        // The public listener: who-am-I, the start of a sign-in and its
        // callback.
        let public = crate::signin::tests::production(false, false);
        let me = |cookie: &str| {
            crate::signin::tests::send(
                &public.router,
                crate::signin::tests::get("/session/me", Some(cookie)),
            )
        };
        let signed_in = random_token().expect("cookie");
        let _ = public
            .store
            .insert(
                &SessionKey::of_cookie(&signed_in),
                Session::new(
                    "citizen".to_owned(),
                    "https://id.example".to_owned(),
                    "person-1".to_owned(),
                    serde_json::Map::new(),
                    Vec::new(),
                    harness.clock.now() + Duration::from_secs(3600),
                ),
            )
            .await
            .expect("store")
            .expect("room");
        let signed_in = format!("{}={signed_in}", crate::config::SESSION_COOKIE);
        assert_eq!(me(&signed_in).await.status(), StatusCode::OK);
        public.store.fail_next();
        unavailable(&reply(me(&signed_in).await).await, "who-am-I");

        let start = || {
            crate::signin::tests::send(
                &public.router,
                crate::signin::tests::get("/session/sign-in?return=%2Fapply%2F", None),
            )
        };
        public.store.fail_next();
        unavailable(&reply(start().await).await, "sign-in start");
        let started = start().await;
        assert_eq!(started.status(), StatusCode::FOUND);
        let flow = crate::signin::tests::pair(&crate::signin::tests::cookie_named(
            &started,
            crate::config::FLOW_COOKIE,
        ));
        public.store.fail_next();
        let callback = reply(
            crate::signin::tests::send(
                &public.router,
                crate::signin::tests::get("/session/callback?code=c&state=s", Some(&flow)),
            )
            .await,
        )
        .await;
        assert_eq!(callback.status, StatusCode::SERVICE_UNAVAILABLE);
        let page = String::from_utf8(callback.body.clone()).expect("utf-8");
        assert!(page.contains("sign-in-unavailable"), "{page}");
        assert_eq!(callback.header("location"), None);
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
                        harness.end(&cookie).expect("signed out");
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

    #[tokio::test]
    async fn a_swap_reads_the_store_before_and_after_its_audit_only() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _cookie) = harness.pass_for("citizen").await;
        let before = harness.store.reads();
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.authorization().is_some());
        assert_eq!(harness.store.reads() - before, 2, "a swap as the caller");

        // A service swap on a person's pass reads once more, after its token
        // fetch.
        let fx = ActingForSwapFixture::with_service_tokens().await;
        let admitted = fx.admit("service", None).await;
        let before = fx.harness.store.reads();
        let reply = fx
            .harness
            .service_swap(&admitted.pass, SWAP_BREG.target)
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            fx.harness.store.reads() - before,
            3,
            "a swap as the service"
        );
    }

    #[tokio::test]
    async fn sign_out_while_the_swap_audit_is_written_withholds_the_credential() {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, cookie) = harness.pass_for("citizen").await;
        let store = harness.store.clone();
        let key = SessionKey::of_cookie(&cookie);
        lines.on_next_write(move || {
            assert!(at_once(store.remove(&key)).expect("store").is_some());
        });
        let reply = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.code(), "session.expired");
        assert_eq!(reply.authorization(), None);
        let swaps = lines.responses("function-swap");
        let [allowed, withheld] = swaps.as_slice() else {
            panic!("an allowed and a withheld swap: {swaps:?}");
        };
        assert_eq!(allowed["outcome"], "ok");
        assert_eq!(withheld["outcome"], "refused");
        assert_eq!(withheld["reason"], "expired");
        assert!(withheld["credentialWithheldFor"].is_string());
    }

    #[tokio::test]
    async fn sign_out_during_a_service_token_fetch_refuses_the_swap() {
        let fx = ActingForSwapFixture::with_service_tokens().await;
        let admitted = fx.admit("service", None).await;
        let store = fx.harness.store.clone();
        let key = fx.key();
        fx.service_server
            .as_ref()
            .expect("a token server")
            .on_next_token(move || {
                assert!(at_once(store.remove(&key)).expect("store").is_some());
            });
        let reply = fx
            .harness
            .service_swap(&admitted.pass, SWAP_BREG.target)
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.code(), "session.expired");
        assert_eq!(reply.authorization(), None);
        let swaps = fx.lines.responses("function-swap");
        let [refused] = swaps.as_slice() else {
            panic!("one refused swap: {swaps:?}");
        };
        assert_eq!(refused["outcome"], "refused");
        assert_eq!(refused["reason"], "expired");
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
                    acting_for: None,
                },
                function: "renew".to_owned(),
                as_caller: vec![],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
                bound: harness.checker.passes().now() + Duration::from_secs(10),
            })
            .expect("minted");
        let value = pass.expose().to_owned();
        let headers = super::super::CallHeaders {
            pass,
            call_id: "call-id-shown".to_owned(),
            caller: "caller-canary".to_owned(),
            acting_for: Some("party-canary".to_owned()),
            timeout_milliseconds: 7,
            traceparent: "trace-shown".to_owned(),
            machine: false,
            webhook: None,
            public: false,
        };
        let printed = format!("{headers:?}");
        assert!(printed.contains("call-id-shown"), "{printed}");
        assert!(printed.contains("trace-shown"), "{printed}");
        assert!(!printed.contains("caller-canary"), "{printed}");
        assert!(!printed.contains("party-canary"), "{printed}");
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

    fn person_holder(kind: &str) -> PassHolder {
        PassHolder::Person {
            session: SessionKey::of_cookie("session-a"),
            kind: kind.to_owned(),
            principal: "service-looking-pseudonym".to_owned(),
            acting_for: None,
        }
    }

    fn service_holder(client_id: &str, role: Option<&str>) -> PassHolder {
        crate::pass::tests::service_holder("person-looking-pseudonym", client_id, role)
    }

    fn grant_for(
        clock: &crate::clock::ManualClock,
        holder: PassHolder,
        service_role: Option<&str>,
    ) -> PassGrant {
        let product = || PassProduct {
            product: "permits".to_owned(),
            module: "breg".to_owned(),
        };
        let (function, as_caller, call_id) = match &holder {
            PassHolder::Person { .. } => {
                ("renew", vec![product()], "0123456789abcdef0123456789abcdef")
            }
            PassHolder::Service { .. } | PassHolder::Webhook { .. } => {
                ("renew", Vec::new(), "fedcba9876543210fedcba9876543210")
            }
            PassHolder::Public { .. } => ("browse", Vec::new(), "0123456789abcdef0123456789abcdef"),
        };
        PassGrant {
            holder,
            function: function.to_owned(),
            as_caller,
            as_service: service_role.map(|role| crate::pass::PassService {
                role: role.to_owned(),
                products: vec![product()],
            }),
            call_id: call_id.to_owned(),
            deadline: clock.now() + Duration::from_secs(10),
            bound: clock.now() + Duration::from_secs(10),
        }
    }

    fn header_str(response: &Response, name: impl header::AsHeaderName) -> Option<&str> {
        response.headers().get(name)?.to_str().ok()
    }

    #[tokio::test]
    async fn swap_handoff_preserves_caller_kind_audience_and_independent_roles() {
        let clock = crate::clock::ManualClock::new();
        let (signer, verifier) = signed_swap_keys();
        let person = grant_for(&clock, person_holder("citizen"), Some("lookup"));
        let machine = grant_for(
            &clock,
            service_holder("scheduler-client", Some("scheduler")),
            Some("lookup"),
        );
        let default_machine = grant_for(
            &clock,
            service_holder("default-client", None),
            Some("lookup"),
        );

        let cases = [
            (
                "person-as-caller",
                &person,
                PERSON,
                None,
                "person-bearer",
                CallContextCallerKind::Person,
                None,
            ),
            (
                "person-as-service",
                &person,
                CASEWORK,
                Some("lookup"),
                "person-service-bearer",
                CallContextCallerKind::Person,
                None,
            ),
            (
                "machine-as-service",
                &machine,
                CASEWORK,
                Some("lookup"),
                "machine-service-bearer",
                CallContextCallerKind::Service,
                Some("scheduler"),
            ),
            (
                "default-as-service",
                &default_machine,
                PERSON,
                Some("lookup"),
                "default-service-bearer",
                CallContextCallerKind::Service,
                None,
            ),
        ];

        for (label, grant, audience, service_role, bearer, expected_kind, expected_caller_role) in
            cases
        {
            let handoff = SwapHandoff {
                grant,
                audience,
                service_role,
            };
            let (client_id, caller_role) = match &handoff.grant.holder {
                PassHolder::Service {
                    client,
                    client_id,
                    role,
                    ..
                } => {
                    assert!(
                        client != client_id,
                        "{label}: verified client_id must differ from journal pseudonym"
                    );
                    (Some(client_id.as_str()), role.as_deref())
                }
                PassHolder::Person { .. }
                | PassHolder::Public { .. }
                | PassHolder::Webhook { .. } => (None, None),
            };
            let expected_client_id = match (expected_kind, expected_caller_role) {
                (CallContextCallerKind::Service, Some(_)) => Some("scheduler-client"),
                (CallContextCallerKind::Service, None) => Some("default-client"),
                (CallContextCallerKind::Person, _) => None,
            };
            assert_eq!(
                handoff.grant.holder.caller_kind(),
                Some(expected_kind),
                "{label}"
            );
            assert!(
                client_id == expected_client_id && caller_role == expected_caller_role,
                "{label}: verified client_id or caller role mismatch"
            );
            assert_eq!(handoff.service_role, service_role, "{label}");
            assert_eq!(handoff.audience, audience, "{label}");
            assert_eq!(handoff.verify(), Ok(expected_kind), "{label}");

            let token = BearerToken::new(bearer).expect("token");
            let signed = sign_handoff_for_test(&signer, &handoff, bearer).await;
            let response =
                swapped(Decision::allow(Some(token)), &handoff, signed, None).into_response();
            assert_eq!(response.status(), StatusCode::OK, "{label}");
            assert_eq!(
                header_str(&response, header::AUTHORIZATION),
                Some(format!("Bearer {bearer}").as_str()),
                "{label}"
            );
            assert!(
                header_str(&response, TRACEPARENT_HEADER)
                    .is_some_and(|trace| trace.starts_with(&format!("00-{}-", grant.call_id))),
                "{label}"
            );
            assert_signed_allow_context_headers(
                label,
                response.headers(),
                ORDINARY_SWAP_UNRELATED_REMOVES,
            );
            let txn_token = header_str(&response, TXN_TOKEN_HEADER).expect("txn-token");
            let verified = verifier
                .verify_token_at(txn_token, audience, bearer, SYNTHETIC_WALL_SECS)
                .expect("valid signed context");
            assert_eq!(verified.caller_kind(), expected_kind, "{label}");
            assert_eq!(verified.audience, audience, "{label}");
            assert_eq!(verified.service_role.as_deref(), service_role, "{label}");
            assert_eq!(
                verified
                    .service()
                    .and_then(|service| service.caller_role.as_deref()),
                expected_caller_role,
                "{label}"
            );
        }
    }

    /// An inline delivery is signed as the function itself, via webhook,
    /// with its event and no run; it can never swap as a caller.
    #[tokio::test]
    async fn a_webhook_swap_signs_the_inline_delivery() {
        use registry_platform_oidc::call_context::{CallVia, WebhookDelivery};

        let clock = crate::clock::ManualClock::new();
        let (signer, verifier) = signed_swap_keys();
        let webhook = grant_for(
            &clock,
            PassHolder::Webhook {
                event: "msg_2Lc7".to_owned(),
            },
            Some("lookup"),
        );
        let handoff = SwapHandoff {
            grant: &webhook,
            audience: CASEWORK,
            service_role: Some("lookup"),
        };
        assert_eq!(handoff.verify(), Ok(CallContextCallerKind::Service));
        let signed = sign_handoff_for_test(&signer, &handoff, "webhook-bearer").await;
        let verified = verifier
            .verify_token_at(
                signed.as_str(),
                CASEWORK,
                "webhook-bearer",
                SYNTHETIC_WALL_SECS,
            )
            .expect("valid signed context");
        let service = verified.service().expect("a service subject");
        assert_eq!(
            service.client,
            "urn:registry:service:permits:function:renew"
        );
        assert_eq!(service.via, CallVia::Webhook);
        assert_eq!(service.caller_role, None);
        assert_eq!(service.run, None);
        let context = service.webhook.as_ref().expect("webhook context");
        assert_eq!(context.event_id, "msg_2Lc7");
        assert_eq!(context.delivery, WebhookDelivery::Inline);
        assert_eq!(verified.service_role.as_deref(), Some("lookup"));

        let as_caller = SwapHandoff {
            grant: &webhook,
            audience: PERSON,
            service_role: None,
        };
        assert_eq!(
            as_caller.verify(),
            Err("a webhook pass holder cannot swap as caller")
        );
        let mut no_event = webhook.clone();
        no_event.holder = PassHolder::Webhook {
            event: String::new(),
        };
        let handoff = SwapHandoff {
            grant: &no_event,
            audience: CASEWORK,
            service_role: Some("lookup"),
        };
        assert_eq!(
            handoff.verify(),
            Err("the webhook pass holder is missing its event id")
        );
    }

    #[tokio::test]
    async fn swapped_refuses_public_and_inconsistent_handoffs_fail_closed() {
        captured_logs();
        let clock = crate::clock::ManualClock::new();
        let (signer, _verifier) = signed_swap_keys();
        let public = grant_for(
            &clock,
            PassHolder::Public {
                declaration: DECLARATION.to_owned(),
            },
            Some("lookup"),
        );
        let service_grant =
            |client_id, role| grant_for(&clock, service_holder(client_id, role), Some("lookup"));
        let machine = service_grant("service-client-id-canary", Some("scheduler"));
        let empty_client_id = service_grant("", Some("scheduler"));
        let blank_client_id = service_grant("   ", Some("scheduler"));
        let empty_caller_role = service_grant("service-client-id-canary", Some(""));
        let person = grant_for(&clock, person_holder("citizen"), Some("lookup"));
        let empty_kind = grant_for(&clock, person_holder(""), Some("lookup"));
        let mut empty_call = person.clone();
        empty_call.call_id.clear();
        let mut empty_function = person.clone();
        empty_function.function.clear();

        let cases = [
            (
                &public,
                PERSON,
                Some("lookup"),
                "public passes stay outside the per-call context path",
            ),
            (
                &machine,
                PERSON,
                None,
                "a service pass holder cannot swap as caller",
            ),
            (
                &empty_client_id,
                PERSON,
                Some("lookup"),
                "the service pass holder is missing its verified client id",
            ),
            (
                &blank_client_id,
                PERSON,
                Some("lookup"),
                "the service pass holder is missing its verified client id",
            ),
            (
                &empty_caller_role,
                PERSON,
                Some("lookup"),
                "the service pass holder carries an empty caller role",
            ),
            (
                &empty_kind,
                PERSON,
                None,
                "the person pass holder is missing its sign-in kind",
            ),
            (
                &person,
                PERSON,
                Some("other"),
                "the selected service role does not match the pass grant",
            ),
            (
                &person,
                "",
                None,
                "the resolved product audience is invalid",
            ),
            (
                &person,
                "https://api.example/with space",
                None,
                "the resolved product audience is invalid",
            ),
            (
                &empty_call,
                PERSON,
                None,
                "the pass grant is missing its call id or function",
            ),
            (
                &empty_function,
                PERSON,
                None,
                "the pass grant is missing its call id or function",
            ),
        ];

        let valid_handoff = SwapHandoff {
            grant: &person,
            audience: PERSON,
            service_role: None,
        };
        let signed = sign_handoff_for_test(&signer, &valid_handoff, "bearer-secret-canary").await;

        for (grant, audience, service_role, expected_reason) in cases {
            let handoff = SwapHandoff {
                grant,
                audience,
                service_role,
            };
            assert_eq!(handoff.verify(), Err(expected_reason));
            let token = BearerToken::new("bearer-secret-canary").expect("token");
            let response = swapped(Decision::allow(Some(token)), &handoff, signed.clone(), None)
                .into_response();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(header_str(&response, header::AUTHORIZATION), None);
            assert_eq!(header_str(&response, TXN_TOKEN_HEADER), None);
            assert_eq!(header_str(&response, TRACEPARENT_HEADER), None);
            assert_eq!(
                header_str(&response, ANSWER_MARKER_HEADER),
                Some(ANSWER_MARKER_VALUE)
            );
        }

        let logs = captured_logs();
        assert!(logs.contains("invalid swap handoff"), "{logs}");
        for (index, canary) in [
            "bearer-secret-canary",
            "service-looking-pseudonym",
            "person-looking-pseudonym",
            "service-client-id-canary",
            signed.as_str(),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(!logs.contains(canary), "log leaked canary {index}");
        }
    }

    #[tokio::test]
    async fn function_host_sent_party_header_or_txn_token_is_refused() {
        use registry_platform_oidc::call_context::{
            ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
        };

        captured_logs();
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let cookie = harness.sign_in_short("citizen", Duration::from_secs(10));
        let pass = harness.pass_of(&cookie).await;
        let bearer = format!("Bearer {pass}");
        let target = "/pass/products/permits/records";
        // Half the access-token lifetime, inside the pass deadline, so a valid swap renews.
        harness.clock.advance(Duration::from_secs(5));

        let forbidden_cases = [
            (ACTING_FOR_HEADER, "pass-party-canary"),
            (ACTING_FOR_HEADER, ""),
            (ACTING_FOR_ACTOR_HEADER, "pass-actor-canary"),
            (ACTING_FOR_ACTOR_HEADER, ""),
            (TXN_TOKEN_HEADER, "pass-txn-canary"),
            (TXN_TOKEN_HEADER, ""),
        ];

        for (header_name, header_value) in forbidden_cases {
            let swap = harness
                .door(
                    "GET",
                    target,
                    &[
                        ("authorization", &bearer),
                        (FUNCTION_AUTHORITY_HEADER, CALLER_AUTHORITY),
                        (DECLARATION_DIGEST_HEADER, DECLARATION),
                        (header_name, header_value),
                    ],
                )
                .await;
            assert_eq!(
                swap.status,
                StatusCode::FORBIDDEN,
                "{header_name}={header_value}"
            );
            assert_eq!(
                swap.code(),
                "session.refused",
                "{header_name}={header_value}"
            );
            assert_eq!(
                swap.header(ANSWER_MARKER_HEADER),
                Some(ANSWER_MARKER_VALUE),
                "{header_name}={header_value}"
            );
            assert_eq!(swap.header("cache-control"), Some("no-store"));
            assert_eq!(swap.authorization(), None, "{header_name}={header_value}");

            let release = harness.release(&pass, &[(header_name, header_value)]).await;
            assert_eq!(
                release.status,
                StatusCode::FORBIDDEN,
                "release {header_name}={header_value}"
            );
            assert_eq!(
                release.code(),
                "session.refused",
                "release {header_name}={header_value}"
            );
            assert_eq!(
                release.header(ANSWER_MARKER_HEADER),
                Some(ANSWER_MARKER_VALUE)
            );
            assert_eq!(release.header("cache-control"), Some("no-store"));
            assert_eq!(release.authorization(), None);
            assert!(
                harness.checker.passes().find(&pass).is_some(),
                "refused release must keep pass live for {header_name}={header_value}"
            );
        }

        // Refusals happen before token renewal and are journaled once each on the live pass.
        assert_eq!(harness.issuer.refresh_calls(), 0);
        let refused = lines.responses("function-swap");
        assert_eq!(refused.len(), forbidden_cases.len() * 2, "{refused:?}");
        for record in &refused {
            assert_eq!(record["outcome"], "refused", "{record}");
            assert_eq!(record["reason"], "refused", "{record}");
        }

        // Valid control swap without those headers succeeds and renews the due token.
        let allowed = harness.swap(&pass, target).await;
        assert_eq!(allowed.status, StatusCode::OK);
        assert_eq!(
            allowed.authorization(),
            Some(harness.bearer(&cookie, PERSON))
        );
        assert_eq!(harness.issuer.refresh_calls(), 1);

        // Valid release without those headers succeeds, and end accounting keeps all 6 refused swaps.
        let released = harness
            .release(&pass, &[(FUNCTION_STATUS_HEADER, "200")])
            .await;
        assert_eq!(released.status, StatusCode::NO_CONTENT);
        harness.clock.advance(Duration::from_secs(5));
        harness.store.reap().await;
        let end = the_end(&harness, &lines).await;
        assert_eq!(end["ended"], "released");
        assert_eq!(end["swaps"], json!({"breg": {"ok": 1, "refused": 6}}));

        // Public pass swaps and releases also refuse all three headers without releasing or journaling.
        let public_lines = AuditLines::default();
        let public_runtime = crate::config::functions_tests::with_public_function();
        let public_harness = Harness::with_functions(&public_runtime, &public_lines);
        let admitted = public_harness
            .call("GET", "/check/api/functions/renew", &[])
            .await;
        assert_eq!(admitted.status, StatusCode::OK);
        let public_pass = admitted
            .header("registry-call-pass")
            .expect("public pass")
            .to_owned();
        let public_bearer = format!("Bearer {public_pass}");
        for (header_name, header_value) in forbidden_cases {
            let swap = public_harness
                .door(
                    "GET",
                    target,
                    &[
                        ("authorization", &public_bearer),
                        (FUNCTION_AUTHORITY_HEADER, SERVICE_AUTHORITY),
                        (DECLARATION_DIGEST_HEADER, DECLARATION),
                        (header_name, header_value),
                    ],
                )
                .await;
            assert_eq!(
                swap.status,
                StatusCode::FORBIDDEN,
                "public {header_name}={header_value}"
            );
            assert_eq!(swap.code(), "session.refused");
            assert_eq!(swap.authorization(), None);
            assert_eq!(swap.header(PUBLIC_PASS_HEADER), Some("true"));

            let release = public_harness
                .release(&public_pass, &[(header_name, header_value)])
                .await;
            assert_eq!(release.status, StatusCode::FORBIDDEN);
            assert_eq!(release.code(), "session.refused");
            assert_eq!(public_harness.checker.passes().live(), 1);
        }
        assert_eq!(
            public_harness
                .release(&public_pass, &[(FUNCTION_STATUS_HEADER, "200")])
                .await
                .status,
            StatusCode::NO_CONTENT
        );
        assert!(public_lines.text().is_empty());

        let logs = captured_logs();
        for canary in ["pass-party-canary", "pass-actor-canary", "pass-txn-canary"] {
            assert!(!logs.contains(canary), "log leaked header value {canary}");
        }
    }

    #[test]
    fn swap_facts_derives_caller_kind_from_pass_holder_not_authority_header() {
        let clock = crate::clock::ManualClock::new();
        let cases = [
            (
                grant_for(
                    &clock,
                    service_holder("scheduler-client", Some("scheduler")),
                    Some("lookup"),
                ),
                CALLER_AUTHORITY,
                Some("service"),
            ),
            (
                grant_for(&clock, person_holder("citizen"), None),
                SERVICE_AUTHORITY,
                Some("person"),
            ),
            (
                grant_for(
                    &clock,
                    PassHolder::Public {
                        declaration: DECLARATION.to_owned(),
                    },
                    None,
                ),
                SERVICE_AUTHORITY,
                None,
            ),
        ];
        for (grant, authority, expected) in cases {
            let mut headers = HeaderMap::new();
            headers.insert(
                FUNCTION_AUTHORITY_HEADER,
                axum::http::HeaderValue::from_static(authority),
            );
            let facts = swap_facts(&grant, &Method::GET, None, "/records", &headers);
            assert_eq!(facts.caller_kind_value(), expected);
        }
    }

    const ORDINARY_SWAP_UNRELATED_REMOVES: &[&str] = &[
        "cookie",
        "registry-function-authority",
        "registry-declaration-digest",
        "registry-bundle-digest",
    ];
    const PUBLIC_SWAP_UNRELATED_REMOVES: &[&str] = &[
        "cookie",
        "registry-function-authority",
        "registry-declaration-digest",
        "registry-bundle-digest",
        "traceparent",
        "tracestate",
        "baggage",
        "x-request-id",
        "user-agent",
        "x-forwarded-for",
        "forwarded",
    ];

    async fn pass_door_allow_cases() -> Vec<(
        &'static str,
        HeaderMap,
        &'static [&'static str],
        &'static [&'static str],
    )> {
        let lines = AuditLines::default();
        let harness = harness(&lines);
        let (pass, _) = harness.pass_for("citizen").await;
        let ordinary = harness.swap(&pass, "/pass/products/permits/records").await;
        assert_eq!(ordinary.status, StatusCode::OK);
        let public = Answer::Swapped {
            token: BearerToken::new("public-service-token").expect("token"),
            signed: None,
        }
        .into_response();
        assert_eq!(public.status(), StatusCode::OK);
        [
            (
                "signed caller pass swap",
                ordinary.headers,
                &[TXN_TOKEN_HEADER][..],
                ORDINARY_SWAP_UNRELATED_REMOVES,
                true,
            ),
            (
                "public pass swap",
                public.into_parts().0.headers,
                &[][..],
                PUBLIC_SWAP_UNRELATED_REMOVES,
                false,
            ),
        ]
        .into_iter()
        .map(
            |(label, headers, expected_set, expected_unrelated, expects_traceparent)| {
                assert_eq!(
                    headers.get_all(header::AUTHORIZATION).iter().count(),
                    1,
                    "{label}"
                );
                assert_eq!(
                    headers.get_all(TRACEPARENT_HEADER).iter().count(),
                    usize::from(expects_traceparent),
                    "{label}"
                );
                (label, headers, expected_set, expected_unrelated)
            },
        )
        .collect()
    }

    #[tokio::test]
    async fn every_allow_sets_or_removes_each_context_header_never_both() {
        for (label, headers, expected_set, expected_unrelated) in pass_door_allow_cases().await {
            if expected_set.is_empty() {
                assert_allow_removes_context_headers(label, &headers, expected_unrelated);
            } else {
                assert_eq!(expected_set, &[TXN_TOKEN_HEADER]);
                assert_signed_allow_context_headers(label, &headers, expected_unrelated);
            }
        }
    }

    #[tokio::test]
    async fn caller_sent_context_header_without_refusal_never_reaches_upstream() {
        // Swap request omits CALL_CONTEXT_HEADERS (modeling a gateway that
        // failed to forward them to the pass door), so Envoy's
        // overwrite-then-remove order ensures signed swaps replace caller-sent
        // Txn-Token and remove both party headers, while public swaps strip
        // all three.
        for (label, headers, expected_set, expected_unrelated) in pass_door_allow_cases().await {
            assert_unseen_caller_context_headers_overwritten_or_removed(
                label,
                &headers,
                expected_set,
                expected_unrelated,
            );
        }
    }

    const SYNTHETIC_WALL_SECS: i64 = 1_767_225_600;

    fn wall_time(unix_seconds: i64, millis: u64) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp_nanos(
            i128::from(unix_seconds) * 1_000_000_000 + i128::from(millis) * 1_000_000,
        )
        .expect("valid synthetic UTC wall time")
    }

    use registry_platform_oidc::call_context::{
        CallContextSigner, CallContextValidationError, CallContextVerificationError,
        CallContextVerifier, CallVia, VerifiedCallContext, ACTING_FOR_ACTOR_HEADER,
        ACTING_FOR_HEADER,
    };

    struct SignedSwapSession {
        harness: Harness,
        verifier: CallContextVerifier,
        cookie: String,
        pass: String,
        call_id: String,
        journal_pseudonym: String,
    }

    impl SignedSwapSession {
        async fn start(
            runtime: &str,
            lines: &AuditLines,
            signer: CallContextSigner,
            verifier: CallContextVerifier,
            wall_base: time::OffsetDateTime,
            override_lifetime: Option<Duration>,
        ) -> Self {
            let harness = Harness::with_functions_and_signer(runtime, lines, signer);
            assert_eq!(harness.config.origin(), verifier.trust_domain());
            assert!(harness.checker.call_context_signer().is_some());
            harness.clock.set_wall_base(wall_base);

            let cookie = harness.sign_in("citizen");
            let admitted = harness.pass_of(&cookie).await;
            let mut grant = harness.checker.passes().find(&admitted).expect("live pass");
            let call_id = grant.call_id.clone();
            let PassHolder::Person { principal, .. } = &grant.holder else {
                panic!("expected person pass holder");
            };
            let journal_pseudonym = principal.clone();
            let pass = match override_lifetime {
                Some(lifetime) => {
                    harness.checker.passes().discard(&admitted);
                    grant.deadline = harness.clock.now() + lifetime;
                    harness
                        .checker
                        .passes()
                        .mint(grant)
                        .expect("minted pass")
                        .expose()
                        .to_owned()
                }
                None => admitted,
            };
            Self {
                harness,
                verifier,
                cookie,
                pass,
                call_id,
                journal_pseudonym,
            }
        }

        async fn swap_and_verify(
            &self,
            label: &str,
            iat: i64,
            expected_lifetime_secs: i64,
            stale_check: Option<(i64, CallContextVerificationError)>,
        ) -> VerifiedCallContext {
            let reply = self
                .harness
                .swap(&self.pass, "/pass/products/permits/records")
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{label}");
            assert_eq!(
                reply.headers.get_all(header::AUTHORIZATION).iter().count(),
                1,
                "{label}: authorization count"
            );
            let actual_auth = reply.headers.get(header::AUTHORIZATION).expect("bearer");
            assert!(
                *actual_auth == self.harness.bearer(&self.cookie, PERSON),
                "{label}: authorization mismatch"
            );
            let bearer = actual_auth
                .to_str()
                .ok()
                .and_then(|value| value.strip_prefix("Bearer "))
                .expect("Bearer header");

            assert_signed_allow_context_headers(
                label,
                &reply.headers,
                ORDINARY_SWAP_UNRELATED_REMOVES,
            );
            let txn_token = reply
                .headers
                .get(TXN_TOKEN_HEADER)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_else(|| panic!("{label}: txn-token must be ASCII"));

            let verified = self
                .verifier
                .verify_token_at(txn_token, PERSON, bearer, iat)
                .unwrap_or_else(|err| panic!("{label}: verify failed ({})", err.reason()));
            assert_eq!(
                self.verifier
                    .verify_token_at(txn_token, PERSON, "other-bearer", iat),
                Err(CallContextVerificationError::AccessTokenHashMismatch),
                "{label}: ath binding"
            );
            if let Some((stale_now, expected_err)) = stale_check {
                assert_eq!(
                    self.verifier
                        .verify_token_at(txn_token, PERSON, bearer, stale_now),
                    Err(expected_err),
                    "{label}: stale wall time"
                );
            }

            assert_eq!(verified.call_id, self.call_id, "{label}: txn");
            assert_eq!(
                verified.trust_domain,
                self.harness.config.origin(),
                "{label}: aud"
            );
            assert_eq!(verified.audience, PERSON, "{label}: tctx.audience");
            assert_eq!(verified.issued_at, iat, "{label}: iat");
            assert_eq!(
                verified.expires_at,
                iat + expected_lifetime_secs,
                "{label}: exp"
            );
            assert!(verified.acting_for.is_none(), "{label}: no party");
            assert!(verified.service_role.is_none(), "{label}: no serviceRole");

            let function = verified.function.as_ref().expect("function claims");
            assert_eq!(function.function, "renew", "{label}: scope");
            assert_eq!(function.service, "permits", "{label}: req_wl");
            assert_eq!(
                function.declaration_digest,
                format!("sha256:{DECLARATION}"),
                "{label}: tctx.declarationDigest"
            );

            assert_eq!(
                verified.caller_kind(),
                CallContextCallerKind::Person,
                "{label}: callerKind"
            );
            assert_eq!(verified.via(), CallVia::Page, "{label}: via");
            let person = verified.person().expect("person subject");
            assert_eq!(person.sign_in, "citizen", "{label}: signIn");
            let (expected_issuer, expected_subject) = self
                .harness
                .view(&self.cookie)
                .map(|view| (view.issuer, view.subject))
                .expect("live session person");
            assert!(
                expected_subject != self.journal_pseudonym,
                "{label}: fixture subject differs from pseudonym"
            );
            assert!(
                person.sign_in_issuer == expected_issuer,
                "{label}: signInIssuer"
            );
            assert!(person.subject == expected_subject, "{label}: sub");
            assert!(
                person.subject != self.journal_pseudonym,
                "{label}: sub must not be journal pseudonym"
            );
            verified
        }

        async fn assert_expired_swap_refused(&self, label: &str) {
            let expired = self
                .harness
                .swap(&self.pass, "/pass/products/permits/records")
                .await;
            assert_eq!(expired.status, StatusCode::FORBIDDEN, "{label}");
            assert_eq!(expired.code(), "session.call-ended", "{label}");
            assert!(expired.authorization().is_none(), "{label}");
            for name in [TXN_TOKEN_HEADER, ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
                assert_eq!(
                    expired.headers.get_all(name).iter().count(),
                    0,
                    "{label}: {name}"
                );
            }
        }
    }

    #[tokio::test]
    async fn context_expiry_is_min_of_60s_and_pass_deadline() {
        let base = text();
        let runtime = base.replace(
            "      prefix: /api/functions/renew\n",
            "      prefix: /api/functions/renew\n      timeoutSeconds: 20\n",
        );
        assert_ne!(runtime, base, "timeoutSeconds must be set on renew");
        let (signer, verifier) = signed_swap_keys();

        // (label, override_lifetime_ms, advance_ms, wall_frac_ms, expected_secs, expire_after_ms)
        let cases = [
            ("90s-left-whole-second", Some(90_000), 0, 0, 60, None),
            ("90s-left-0.7s-fraction", Some(90_000), 0, 700, 60, None),
            ("10.4s-left-whole-second", None, 9_600, 0, 11, None),
            ("10.4s-left-0.7s-fraction", None, 9_600, 700, 12, None),
            ("0.4s-left-whole-second", None, 19_600, 0, 1, Some(400)),
            ("0.4s-left-0.7s-fraction", None, 19_600, 700, 2, Some(400)),
            ("subsecond-pass-whole-second", Some(400), 0, 0, 1, Some(400)),
            (
                "subsecond-pass-0.7s-fraction",
                Some(400),
                0,
                700,
                2,
                Some(400),
            ),
        ];

        for (label, override_ms, advance_ms, wall_frac_ms, expected_secs, expire_ms) in cases {
            let lines = AuditLines::default();
            let advance = Duration::from_millis(advance_ms);
            let target_wall = wall_time(SYNTHETIC_WALL_SECS, wall_frac_ms);
            let session = SignedSwapSession::start(
                &runtime,
                &lines,
                signer.clone(),
                verifier.clone(),
                target_wall - advance,
                override_ms.map(Duration::from_millis),
            )
            .await;

            session.harness.clock.advance(advance);
            assert_eq!(session.harness.clock.wall_now(), target_wall, "{label}");
            session
                .swap_and_verify(label, SYNTHETIC_WALL_SECS, expected_secs, None)
                .await;

            if let Some(expire_ms) = expire_ms {
                session
                    .harness
                    .clock
                    .advance(Duration::from_millis(expire_ms));
                session.assert_expired_swap_refused(label).await;
            }
        }
    }

    /// A pass that lives for `maximumSeconds` still signs each swap's context
    /// for at most 60 seconds, and for no longer than the pass has left.
    #[tokio::test]
    async fn long_pass_swap_context_expires_within_60_seconds() {
        let runtime = product_calls_text().replace(
            "maximumSeconds: 30, productCalls: true",
            "maximumSeconds: 300, productCalls: true",
        );
        assert!(runtime.contains("maximumSeconds: 300"));
        let (signer, verifier) = signed_swap_keys();

        // (label, advance_s, expected_secs)
        let cases = [
            ("at-admission", 0, 60),
            ("past-timeout-seconds", 200, 60),
            ("20s-left", 280, 20),
        ];
        for (label, advance_s, expected_secs) in cases {
            let lines = AuditLines::default();
            let advance = Duration::from_secs(advance_s);
            let target_wall = wall_time(SYNTHETIC_WALL_SECS, 0);
            let session = SignedSwapSession::start(
                &runtime,
                &lines,
                signer.clone(),
                verifier.clone(),
                target_wall - advance,
                None,
            )
            .await;
            session.harness.clock.advance(advance);
            session
                .swap_and_verify(label, SYNTHETIC_WALL_SECS, expected_secs, None)
                .await;
        }
    }

    #[tokio::test]
    async fn wall_clock_correction_after_start_changes_signed_times() {
        let (signer, verifier) = signed_swap_keys();
        let lines = AuditLines::default();
        let session = SignedSwapSession::start(
            &text(),
            &lines,
            signer,
            verifier,
            wall_time(SYNTHETIC_WALL_SECS, 0),
            None,
        )
        .await;
        let monotonic_start = session.harness.clock.now();

        let cases = [
            ("initial-wall-time", SYNTHETIC_WALL_SECS, 0, 10, None),
            (
                "forward-correction-1h",
                SYNTHETIC_WALL_SECS + 3_600,
                0,
                10,
                Some((
                    SYNTHETIC_WALL_SECS,
                    CallContextVerificationError::InvalidClaims(
                        CallContextValidationError::IssuedInFuture,
                    ),
                )),
            ),
            (
                "backward-correction-2h",
                SYNTHETIC_WALL_SECS - 7_200,
                700,
                11,
                Some((
                    SYNTHETIC_WALL_SECS,
                    CallContextVerificationError::InvalidClaims(
                        CallContextValidationError::Expired,
                    ),
                )),
            ),
        ];

        for (label, wall_secs, wall_millis, expected_secs, stale_check) in cases {
            let target_wall = wall_time(wall_secs, wall_millis);
            session.harness.clock.set_wall_base(target_wall);
            assert_eq!(session.harness.clock.now(), monotonic_start, "{label}");
            assert_eq!(session.harness.clock.wall_now(), target_wall, "{label}");
            session
                .swap_and_verify(label, wall_secs, expected_secs, stale_check)
                .await;
        }
    }

    #[tokio::test]
    async fn declaration_digest_is_signed_with_its_prefix() {
        let (signer, verifier) = signed_swap_keys();
        let lines = AuditLines::default();
        let session = SignedSwapSession::start(
            &text(),
            &lines,
            signer,
            verifier,
            wall_time(SYNTHETIC_WALL_SECS, 0),
            None,
        )
        .await;
        let verified = session
            .swap_and_verify("prefixed-declaration-digest", SYNTHETIC_WALL_SECS, 10, None)
            .await;
        let function = verified.function.as_ref().expect("function claims");
        assert!(function.declaration_digest.starts_with("sha256:"));
        assert_ne!(function.declaration_digest, DECLARATION);
        let admits = lines.responses("function-admit");
        assert_eq!(admits.len(), 1);
        assert_eq!(admits[0]["declarationDigest"], DECLARATION);
    }

    use std::sync::Arc;

    use registry_platform_crypto::{KeyReadiness, SigningProvider};
    use registry_platform_oidc::call_context::CallContextSigningError;

    use crate::check::tests::{FailingSigningProvider, SIGNING_PROVIDER_ERROR_CANARY};

    const SIGNING_FAIL_QUERY_CANARY: &str = "signing-fail-query-canary";

    fn session_raw_bearer(harness: &Harness, cookie: &str) -> String {
        harness
            .bearer(cookie, PERSON)
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "))
            .expect("synthetic session bearer")
            .to_owned()
    }

    struct SigningFailureExpectation<'a> {
        label: &'a str,
        call_id: &'a str,
        status: StatusCode,
        problem: ProblemKind,
        extra_redacted: &'a [&'a str],
        extra_no_body_or_log: &'a [&'a str],
    }

    struct RefusalAudit<'a> {
        outcome: Option<&'a str>,
        ended: &'a str,
        advance_before_reap: bool,
        /// The refusal follows an allowed record whose credential it withholds.
        withheld: bool,
    }

    async fn assert_refused_signing_reply(
        harness: &Harness,
        lines: &AuditLines,
        response: &Reply,
        [pass, cookie, raw_bearer, subject]: [&str; 4],
        audit: RefusalAudit<'_>,
        expected: SigningFailureExpectation<'_>,
    ) {
        let label = expected.label;
        let pass_secret = &pass[pass.len() - 43..];

        assert_eq!(response.status, expected.status, "{label}: HTTP status");
        assert_problem(response, expected.status, &expected.problem.code());
        for name in [
            header::AUTHORIZATION.as_str(),
            TXN_TOKEN_HEADER,
            ACTING_FOR_HEADER,
            ACTING_FOR_ACTOR_HEADER,
            TRACEPARENT_HEADER,
            "x-envoy-auth-headers-to-remove",
            header::RETRY_AFTER.as_str(),
        ] {
            assert_eq!(
                response.headers.get_all(name).iter().count(),
                0,
                "{label}: refusal at signing must omit {name}"
            );
        }

        let swap_entries: Vec<Value> = lines
            .text()
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line)
                    .unwrap_or_else(|_| panic!("{label}: audit entry must be valid JSON"))
            })
            .filter(|entry| entry["record"]["action"] == "function-swap")
            .collect();
        let swap_responses: Vec<&Value> = swap_entries
            .iter()
            .filter(|entry| entry["phase"] == "response")
            .collect();
        let (allowed, swap) = if audit.withheld {
            assert_eq!(
                swap_entries.len(),
                4,
                "{label}: two swap request+response pairs"
            );
            let [allowed, withheld] = swap_responses.as_slice() else {
                panic!("{label}: an allowed and a withheld swap response");
            };
            assert_eq!(allowed["record"]["outcome"], "ok", "{label}: allowed swap");
            (Some(*allowed), &withheld["record"])
        } else {
            assert_eq!(swap_entries.len(), 2, "{label}: one swap request+response");
            assert!(
                swap_entries
                    .iter()
                    .all(|entry| entry["record"]["outcome"] != "ok"),
                "{label}: refusal at signing must record no allowed swap"
            );
            assert_eq!(swap_responses.len(), 1, "{label}: one swap response");
            (None, &swap_responses[0]["record"])
        };
        assert!(
            swap["outcome"]
                .as_str()
                .is_some_and(|outcome| !outcome.is_empty() && outcome != "ok"),
            "{label}: swap outcome must indicate failure"
        );
        if let Some(outcome) = audit.outcome {
            assert!(
                swap["outcome"].as_str() == Some(outcome),
                "{label}: swap `outcome` mismatch (expected `{outcome}`)"
            );
        }
        for (field, want) in [
            ("reason", expected.problem.suffix()),
            ("event", "session"),
            ("door", "pass"),
            ("function", "renew"),
            ("callerKind", "person"),
            ("authority", "caller"),
            ("module", "breg"),
            ("product", "breg"),
            ("route", "/records"),
            ("methodClass", "read"),
        ] {
            assert!(
                swap[field].as_str() == Some(want),
                "{label}: swap `{field}` mismatch (expected `{want}`)"
            );
        }
        assert!(
            swap["callId"].as_str() == Some(expected.call_id),
            "{label}: swap callId mismatch"
        );
        match allowed {
            Some(allowed) => assert_eq!(
                swap.get("credentialWithheldFor"),
                Some(&allowed["correlation"]),
                "{label}: the refusal withholds the allowed swap's credential"
            ),
            None => assert!(
                swap.get("credentialWithheldFor").is_none(),
                "{label}: refusal at signing occurs before any allowed swap record"
            ),
        }

        if audit.advance_before_reap {
            harness.clock.advance(Duration::from_secs(10));
        }
        harness.store.reap().await;
        let end = the_end(harness, lines).await;
        assert!(
            end["ended"].as_str() == Some(audit.ended),
            "{label}: ended mismatch"
        );
        assert_eq!(
            end["swaps"].as_object().map(serde_json::Map::len),
            Some(1),
            "{label}: end swaps must cover only breg"
        );
        for (counter, want) in [("ok", 0), ("refused", 1)] {
            assert_eq!(
                end["swaps"]["breg"][counter].as_u64(),
                Some(want),
                "{label}: end `{counter}` count"
            );
        }

        let body_text = std::str::from_utf8(&response.body)
            .unwrap_or_else(|_| panic!("{label}: problem body must be UTF-8"));
        let final_audit = lines.text();
        let logs = captured_logs();
        let check_redacted = |kind: &str, sinks: &[(&str, &str)], needles: &[&str]| {
            for (index, needle) in needles.iter().enumerate() {
                assert!(!needle.is_empty(), "{label}: empty fixture {kind} #{index}");
                for (sink, text) in sinks {
                    assert!(
                        !text.contains(needle),
                        "{label}: {sink} leaked {kind} #{index}"
                    );
                }
            }
        };
        let all_sinks = [
            ("response body", body_text),
            ("audit journal", final_audit.as_str()),
            ("logs", logs.as_str()),
        ];
        let body_and_log = [("response body", body_text), ("logs", logs.as_str())];
        let base_secrets = [
            pass,
            pass_secret,
            cookie,
            raw_bearer,
            subject,
            SIGNING_FAIL_QUERY_CANARY,
            SIGNING_PROVIDER_ERROR_CANARY,
        ];
        check_redacted("sensitive value", &all_sinks, &base_secrets);
        check_redacted("extra sensitive value", &all_sinks, expected.extra_redacted);
        check_redacted("call id", &body_and_log, &[expected.call_id]);
        check_redacted("call value", &body_and_log, expected.extra_no_body_or_log);
    }

    async fn assert_signing_failure_swap(
        harness: &Harness,
        lines: &AuditLines,
        pass: &str,
        cookie: &str,
        expected: SigningFailureExpectation<'_>,
    ) {
        captured_logs();
        let raw_bearer = session_raw_bearer(harness, cookie);
        let (_issuer, subject) = harness
            .view(cookie)
            .map(|view| (view.issuer, view.subject))
            .expect("live session person");
        let target = format!("/pass/products/permits/records?name={SIGNING_FAIL_QUERY_CANARY}");
        let response = harness.swap(pass, &target).await;
        assert_refused_signing_reply(
            harness,
            lines,
            &response,
            [pass, cookie, &raw_bearer, &subject],
            RefusalAudit {
                outcome: None,
                ended: "deadline",
                advance_before_reap: true,
                withheld: false,
            },
            expected,
        )
        .await;
    }

    async fn run_provider_signing_failure(
        label: &str,
        readiness: KeyReadiness,
        expected_calls: usize,
    ) {
        let provider = Arc::new(FailingSigningProvider::new(readiness));
        let signer = CallContextSigner::new("https://app.example", provider.clone())
            .expect("call context signer");
        assert_eq!(signer.readiness(), readiness, "{label}: signer readiness");

        let lines = AuditLines::default();
        let harness = Harness::with_functions_and_signer(&text(), &lines, signer);
        harness
            .clock
            .set_wall_base(wall_time(SYNTHETIC_WALL_SECS, 0));
        let (pass, cookie) = harness.pass_for("citizen").await;
        let call_id = harness.checker.passes().find(&pass).expect("live").call_id;

        assert_signing_failure_swap(
            &harness,
            &lines,
            &pass,
            &cookie,
            SigningFailureExpectation {
                label,
                call_id: &call_id,
                status: StatusCode::SERVICE_UNAVAILABLE,
                problem: ProblemKind::Unavailable,
                extra_redacted: &[provider.key_id()],
                extra_no_body_or_log: &[],
            },
        )
        .await;
        assert_eq!(provider.calls(), expected_calls, "{label}: sign call count");
    }

    #[tokio::test]
    async fn signing_failure_hands_over_no_bearer_and_records_no_allowed_swap_when_provider_not_ready(
    ) {
        run_provider_signing_failure("provider-not-ready", KeyReadiness::NotReady, 0).await;
    }

    #[tokio::test]
    async fn signing_failure_hands_over_no_bearer_and_records_no_allowed_swap_when_provider_fails()
    {
        run_provider_signing_failure("provider-fails", KeyReadiness::Ready, 1).await;
    }

    #[tokio::test]
    async fn signing_failure_hands_over_no_bearer_and_records_no_allowed_swap_on_invalid_input() {
        const INVALID_TXN_CALL_ID: &str = "invalid-txn\tcall-canary";

        let (signer, _verifier) = signed_swap_keys();
        let key_id = signer.key_id().to_owned();
        let lines = AuditLines::default();
        let harness = Harness::with_functions_and_signer(&text(), &lines, signer.clone());
        harness
            .clock
            .set_wall_base(wall_time(SYNTHETIC_WALL_SECS, 0));

        let (admitted, cookie) = harness.pass_for("citizen").await;
        let mut grant = harness.checker.passes().find(&admitted).expect("live pass");
        let (sign_in_issuer, subject) = harness
            .view(&cookie)
            .map(|view| (view.issuer, view.subject))
            .expect("live session person");
        let raw_bearer = session_raw_bearer(&harness, &cookie);

        // Verify the fixture against the actual shared CallContextSigner
        // validation and SwapHandoff::verify before driving the swap.
        let sign_input = |call_id: &str| CallContextSigningInput {
            call_id: call_id.to_owned(),
            audience: PERSON.to_owned(),
            call: CallContextCall::PersonFunction {
                person: CallContextPerson {
                    sign_in_issuer: sign_in_issuer.clone(),
                    subject: subject.clone(),
                    sign_in: "citizen".to_owned(),
                },
                function: CallContextFunction {
                    function: "renew".to_owned(),
                    service: "permits".to_owned(),
                    declaration_digest: format!("sha256:{DECLARATION}"),
                },
                service_role: None,
                acting_for: None,
            },
        };
        let (iat, exp) = (SYNTHETIC_WALL_SECS, SYNTHETIC_WALL_SECS + 10);
        assert!(
            signer
                .sign_at(&sign_input(&grant.call_id), &raw_bearer, iat, exp)
                .await
                .is_ok(),
            "control signing input with valid call_id must sign"
        );
        assert_eq!(
            signer
                .sign_at(&sign_input(INVALID_TXN_CALL_ID), &raw_bearer, iat, exp)
                .await
                .expect_err("control-char txn call_id must fail shared validation"),
            CallContextSigningError::InvalidClaims(CallContextValidationError::InvalidClaimValue(
                "txn"
            )),
            "fixture must trigger InvalidClaimValue(txn) inside CallContextSigner"
        );

        grant.call_id = INVALID_TXN_CALL_ID.to_owned();
        assert_eq!(
            SwapHandoff {
                grant: &grant,
                audience: PERSON,
                service_role: None,
            }
            .verify(),
            Ok(CallContextCallerKind::Person),
            "re-minted invalid-txn grant must pass SwapHandoff::verify and reach signing"
        );

        harness.checker.passes().discard(&admitted);
        let pass = harness
            .checker
            .passes()
            .mint(grant)
            .expect("re-minted pass")
            .expose()
            .to_owned();

        assert_signing_failure_swap(
            &harness,
            &lines,
            &pass,
            &cookie,
            SigningFailureExpectation {
                label: "invalid-signing-input",
                call_id: INVALID_TXN_CALL_ID,
                status: StatusCode::INTERNAL_SERVER_ERROR,
                problem: ProblemKind::Internal,
                extra_redacted: &[&key_id],
                extra_no_body_or_log: &["invalid-txn", "call-canary"],
            },
        )
        .await;
    }

    #[tokio::test]
    async fn signing_failure_hands_over_no_bearer_and_records_no_allowed_swap_when_signer_absent() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions_without_signer(&text(), &lines);
        assert!(
            harness.checker.call_context_signer().is_none(),
            "absent-signer fixture must omit call_context_signer"
        );
        harness
            .clock
            .set_wall_base(wall_time(SYNTHETIC_WALL_SECS, 0));
        let (pass, cookie) = harness.pass_for("citizen").await;
        let call_id = harness.checker.passes().find(&pass).expect("live").call_id;

        assert_signing_failure_swap(
            &harness,
            &lines,
            &pass,
            &cookie,
            SigningFailureExpectation {
                label: "absent-signer",
                call_id: &call_id,
                status: StatusCode::INTERNAL_SERVER_ERROR,
                problem: ProblemKind::Internal,
                extra_redacted: &[],
                extra_no_body_or_log: &[],
            },
        )
        .await;
    }

    #[tokio::test]
    async fn record_swap_refuses_and_journals_when_pass_ends_or_person_missing_at_signing() {
        let cases = [
            (
                "at-deadline-at-signing",
                true,
                StatusCode::FORBIDDEN,
                ProblemKind::CallEnded,
                "deadline",
            ),
            (
                "missing-person-at-signing",
                false,
                StatusCode::UNAUTHORIZED,
                ProblemKind::Expired,
                "session-ended",
            ),
        ];

        let mut authority_headers = HeaderMap::new();
        authority_headers.insert(
            FUNCTION_AUTHORITY_HEADER,
            HeaderValue::from_static(CALLER_AUTHORITY),
        );

        for (label, expire_pass, status, problem, expected_ended) in cases {
            captured_logs();
            let lines = AuditLines::default();
            let harness = harness(&lines);
            harness
                .clock
                .set_wall_base(wall_time(SYNTHETIC_WALL_SECS, 0));

            let (pass, cookie) = harness.pass_for("citizen").await;
            let grant = harness.checker.passes().find(&pass).expect("live pass");
            let (_issuer, subject) = harness
                .view(&cookie)
                .map(|view| (view.issuer, view.subject))
                .expect("live session person");
            let token = harness
                .view(&cookie)
                .and_then(|view| view.access(PERSON))
                .expect("selected bearer")
                .token;
            let raw_bearer = session_raw_bearer(&harness, &cookie);
            let module = harness
                .config
                .modules
                .iter()
                .find(|module| module.id.as_str() == "breg")
                .expect("breg module");
            let facts = swap_facts(
                &grant,
                &Method::GET,
                Some(module),
                "/records",
                &authority_headers,
            );
            let handoff = SwapHandoff {
                grant: &grant,
                audience: PERSON,
                service_role: None,
            };

            // Earlier liveness checks pass before signing begins.
            let live = harness
                .checker
                .swap_liveness(&grant, &pass)
                .await
                .unwrap_or_else(|_| {
                    panic!("{label}: expected live pass and session before signing")
                });

            // Signing uses the swap's earlier read, so a session that ended
            // since is found after the audit, which withholds the credential.
            if expire_pass {
                harness.clock.advance(Duration::from_secs(10));
            } else {
                harness.end(&cookie).expect("signed out");
            }

            let (answer, counted) = harness
                .checker
                .record_swap(
                    &handoff,
                    live.as_ref(),
                    module.product,
                    &pass,
                    facts,
                    Decision::allow(Some(token)),
                )
                .await;
            assert!(
                matches!(counted, Counted::Refused),
                "{label}: refusal at signing must count as refused"
            );
            harness.checker.passes().count_swap(&pass, "permits", false);

            let response = reply(answer.into_response()).await;
            assert_refused_signing_reply(
                &harness,
                &lines,
                &response,
                [&pass, &cookie, &raw_bearer, &subject],
                RefusalAudit {
                    outcome: Some("refused"),
                    ended: expected_ended,
                    advance_before_reap: !expire_pass,
                    withheld: !expire_pass,
                },
                SigningFailureExpectation {
                    label,
                    call_id: &grant.call_id,
                    status,
                    problem,
                    extra_redacted: &[],
                    extra_no_body_or_log: &[],
                },
            )
            .await;
        }
    }

    use registry_platform_oidc::call_context::ActingForContext;

    const BOOKING: &str = "https://booking.example/api";
    const ADAPTER: &str = "https://adapter.example/api";
    const EVIDENCE: &str = "https://evidence.example/api";
    const NOTIFICATIONS: &str = "https://notifications.example/api";
    const DOCUMENT_GENERATION: &str = "https://document-generation.example/api";
    const FLOW: &str = "urn:example:flow";
    const SERVICE_ROLE: &str = "lookup";
    const SERVICE_CLIENT: &str = "permits-functions-lookup";
    const SECOND_PARTY: &str = "22222222-2222-4222-8222-222222222222";

    #[derive(Clone, Copy)]
    struct SwapTarget {
        target: &'static str,
        audience: &'static str,
        product: &'static str,
    }

    impl SwapTarget {
        const fn new(target: &'static str, audience: &'static str, product: &'static str) -> Self {
            Self {
                target,
                audience,
                product,
            }
        }
    }

    const SWAP_BREG: SwapTarget = SwapTarget::new("/pass/products/permits/records", PERSON, "breg");
    const SWAP_DOCUMENTS: SwapTarget =
        SwapTarget::new("/pass/products/documents/items", DOCUMENTS, "documents");
    const SWAP_CASEWORK: SwapTarget =
        SwapTarget::new("/pass/products/casework/tasks", CASEWORK, "casework");
    const SWAP_BOOKING: SwapTarget =
        SwapTarget::new("/pass/products/booking/slots", BOOKING, "booking");
    const SWAP_ADAPTER: SwapTarget =
        SwapTarget::new("/pass/products/adapter/records", ADAPTER, "adapter");
    const SWAP_EVIDENCE: SwapTarget =
        SwapTarget::new("/pass/products/evidence/assertions", EVIDENCE, "evidence");
    const SWAP_NOTIFICATIONS: SwapTarget = SwapTarget::new(
        "/pass/products/notifications/messages",
        NOTIFICATIONS,
        "notifications",
    );
    const SWAP_DOCUMENT_GENERATION: SwapTarget = SwapTarget::new(
        "/pass/products/document-generation/documents",
        DOCUMENT_GENERATION,
        "document-generation",
    );
    const SWAP_FLOW: SwapTarget = SwapTarget::new(
        "/pass/products/flow/v1/flows/permit-renewal/runs",
        FLOW,
        "flow",
    );
    const CALLER_SWAP_TARGETS: [SwapTarget; 3] = [SWAP_BREG, SWAP_DOCUMENTS, SWAP_BOOKING];
    const ALL_SERVICE_SWAP_TARGETS: [SwapTarget; 9] = [
        SWAP_BREG,
        SWAP_DOCUMENTS,
        SWAP_CASEWORK,
        SWAP_BOOKING,
        SWAP_ADAPTER,
        SWAP_EVIDENCE,
        SWAP_NOTIFICATIONS,
        SWAP_DOCUMENT_GENERATION,
        SWAP_FLOW,
    ];
    const PARTY_SIGNING_TARGETS: [(&str, SwapTarget); 2] = [
        (CALLER_AUTHORITY, SWAP_BREG),
        (CALLER_AUTHORITY, SWAP_DOCUMENTS),
    ];

    fn assert_all_callable_products_covered(targets: &[SwapTarget]) {
        use crate::config::ModuleProduct;

        let all = [
            ModuleProduct::Adapter,
            ModuleProduct::Breg,
            ModuleProduct::Casework,
            ModuleProduct::Documents,
            ModuleProduct::Evidence,
            ModuleProduct::EvidenceOid4vp,
            ModuleProduct::Notifications,
            ModuleProduct::DocumentGeneration,
            ModuleProduct::Booking,
            ModuleProduct::Flow,
        ];
        for kind in all {
            let expected_callable = match kind {
                ModuleProduct::Adapter
                | ModuleProduct::Breg
                | ModuleProduct::Casework
                | ModuleProduct::Documents
                | ModuleProduct::Evidence
                | ModuleProduct::Notifications
                | ModuleProduct::DocumentGeneration
                | ModuleProduct::Booking
                | ModuleProduct::Flow => true,
                ModuleProduct::EvidenceOid4vp => false,
            };
            assert_eq!(
                kind.callable_product_kind().is_some(),
                expected_callable,
                "callable_product_kind for {}",
                kind.as_str()
            );
            assert_eq!(
                targets.iter().any(|target| target.product == kind.as_str()),
                expected_callable,
                "asService swap coverage for {}",
                kind.as_str()
            );
        }
    }

    fn add_acting_for_caller_modules(base: &str) -> String {
        let with_documents = base.replace(
            "    prefix: /api/documents/\n    audience: person\n",
            "    prefix: /api/documents/\n    audience: https://documents.example/api\n    signIns: [citizen]\n",
        );
        assert_ne!(with_documents, base, "documents audience must be updated");
        let with_modules = with_documents.replace(
            "functions:\n",
            concat!(
                "  - id: booking\n",
                "    product: booking\n",
                "    prefix: /api/booking/\n",
                "    audience: https://booking.example/api\n",
                "    signIns: [citizen]\n",
                "functions:\n",
            ),
        );
        assert_ne!(with_modules, with_documents, "modules must be added");
        let runtime = with_modules.replace(
            "asCaller: [{product: permits, module: breg}, {product: documents, module: documents}]",
            "asCaller: [{product: permits, module: breg}, {product: documents, module: documents}, \
             {product: booking, module: booking}]",
        );
        assert_ne!(runtime, with_modules, "asCaller modules must be updated");
        runtime
    }

    fn acting_for_swap_runtime() -> String {
        add_acting_for_caller_modules(&crate::config::functions_tests::with_function())
    }

    fn acting_for_service_swap_runtime(issuer: &str) -> String {
        let dev = crate::config::functions_tests::development_service_runtime();
        let template_issuer =
            crate::config::tests::load(&crate::config::functions_tests::development_service_keys())
                .expect("development service fixture")
                .issuer
                .id;
        let without_namespace: String = dev
            .replace(template_issuer.as_str(), issuer)
            .replace("      requiredScopes: {permits: [records:lookup]}\n", "")
            .replace(
                "audience: https://casework.example/api\n    signIns: []",
                "audience: https://casework.example/api\n    signIns: [staff]",
            )
            .lines()
            .filter(|line| !line.starts_with("cookieNamespace:"))
            .flat_map(|line| [line, "\n"])
            .collect();
        assert!(
            !without_namespace.contains(template_issuer.as_str())
                && without_namespace.contains(issuer)
                && !without_namespace.contains("requiredScopes:")
                && !without_namespace.contains("cookieNamespace:")
                && !without_namespace.contains("signIns: []"),
            "development service fixture must be adapted for swap tests"
        );
        let base = add_acting_for_caller_modules(&without_namespace);
        let with_modules = base.replace(
            "functions:\n",
            concat!(
                "  - id: adapter\n",
                "    product: adapter\n",
                "    prefix: /api/adapter/\n",
                "    audience: https://adapter.example/api\n",
                "    signIns: [staff]\n",
                "  - id: evidence\n",
                "    product: evidence\n",
                "    prefix: /api/evidence/\n",
                "    audience: https://evidence.example/api\n",
                "    signIns: [ops]\n",
                "  - id: notifications\n",
                "    product: notifications\n",
                "    prefix: /api/notifications/\n",
                "    audience: https://notifications.example/api\n",
                "    signIns: [ops]\n",
                "  - id: document-generation\n",
                "    product: document-generation\n",
                "    prefix: /api/document-generation/\n",
                "    audience: https://document-generation.example/api\n",
                "    signIns: [ops]\n",
                "  - id: flow\n",
                "    product: flow\n",
                "    prefix: /api/flow/\n",
                "    audience: urn:example:flow\n",
                "    signIns: []\n",
                "functions:\n",
            ),
        );
        assert_ne!(with_modules, base, "service-only modules must be added");
        let with_ops = with_modules.replace(
            "signIns:\n",
            concat!(
                "signIns:\n",
                "  ops:\n",
                "    clientId: ops-client\n",
                "    clientSecretRef: secret:file/ops-secret\n",
                "    scopes: [records:read]\n",
            ),
        );
        assert_ne!(with_ops, with_modules, "ops sign-in must be added");
        let runtime = with_ops.replace(
            "        products: [{product: permits, module: breg}, {product: review, module: casework}]\n",
            concat!(
                "        products:\n",
                "          - {product: permits, module: breg}\n",
                "          - {product: documents, module: documents}\n",
                "          - {product: casework, module: casework}\n",
                "          - {product: booking, module: booking}\n",
                "          - {product: adapter, module: adapter}\n",
                "          - {product: evidence, module: evidence}\n",
                "          - {product: notifications, module: notifications}\n",
                "          - {product: document-generation, module: document-generation}\n",
                "          - {product: flow, module: flow}\n",
            ),
        );
        assert_ne!(runtime, with_ops, "asService products must be updated");
        runtime
    }

    /// A hook the token server runs once.
    type TokenHook = Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

    struct ServiceTokenServer {
        issuer: String,
        secrets_dir: tempfile::TempDir,
        issued: Arc<std::sync::Mutex<Vec<String>>>,
        /// Run once when the next token is asked for.
        next_token: TokenHook,
        server: tokio::task::AbortHandle,
    }

    impl Drop for ServiceTokenServer {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl ServiceTokenServer {
        async fn start() -> Self {
            use std::collections::HashMap;
            use std::net::Ipv4Addr;
            use std::sync::atomic::{AtomicU64, Ordering};

            use axum::{body::Bytes, routing::post};
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("loopback token listener");
            let addr = listener.local_addr().expect("listener addr");
            let issuer = format!("http://{addr}");
            let issued: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
            let counter = Arc::new(AtomicU64::new(0));
            let route_issuer = issuer.clone();
            let route_issued = issued.clone();
            let next_token: TokenHook = Arc::default();
            let route_next_token = next_token.clone();
            let app = Router::new().route(
                "/oauth2/token",
                post(move |body: Bytes| {
                    let route_issuer = route_issuer.clone();
                    let route_issued = route_issued.clone();
                    let route_next_token = route_next_token.clone();
                    let counter = counter.clone();
                    async move {
                        let form: HashMap<String, String> =
                            url::form_urlencoded::parse(&body).into_owned().collect();
                        assert_eq!(
                            form.get("grant_type").map(String::as_str),
                            Some("client_credentials"),
                            "service token grant_type"
                        );
                        let resource = form.get("resource").expect("service resource");
                        let seq = counter.fetch_add(1, Ordering::SeqCst);
                        let header = URL_SAFE_NO_PAD
                            .encode(json!({"alg": "EdDSA", "typ": "at+jwt"}).to_string());
                        let exp = OffsetDateTime::now_utc().unix_timestamp() + 3600;
                        let claims = URL_SAFE_NO_PAD.encode(
                            json!({
                                "iss": route_issuer,
                                "aud": resource,
                                "client_id": SERVICE_CLIENT,
                                "exp": exp,
                                "jti": format!("svc-token-{seq}"),
                            })
                            .to_string(),
                        );
                        let token = format!("{header}.{claims}.synthetic-service-sig");
                        route_issued.lock().expect("issued").push(token.clone());
                        if let Some(hook) = route_next_token.lock().expect("next token").take() {
                            hook();
                        }
                        axum::Json(json!({
                            "token_type": "Bearer",
                            "access_token": token,
                            "expires_in": 600,
                        }))
                    }
                }),
            );
            let server = tokio::spawn(async move {
                axum::serve(listener, app)
                    .await
                    .expect("service token server");
            })
            .abort_handle();

            let secrets_dir = tempfile::tempdir().expect("service key directory");
            let key = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("service key");
            crate::issuer::tests::write_fixture_secret(
                secrets_dir.path(),
                "lookup-key",
                &crate::issuer::tests::fixture_key_document(&key).to_string(),
            );
            Self {
                issuer,
                secrets_dir,
                issued,
                next_token,
                server,
            }
        }

        fn load_tokens(
            &self,
            config: &crate::config::RuntimeConfig,
        ) -> crate::service_tokens::ServiceTokens {
            use std::collections::HashMap;

            use registry_platform_config::{SecretProvider, SecretResolver};
            use registry_platform_httputil::PeerPolicy;

            let resolver = SecretResolver::new([SecretProvider::File], self.secrets_dir.path())
                .expect("service secret resolver");
            crate::service_tokens::ServiceTokens::load(
                config,
                &resolver,
                PeerPolicy::RefuseDevelopmentPeer,
                &HashMap::new(),
            )
            .expect("service tokens")
        }

        fn issued_tokens(&self) -> Vec<String> {
            self.issued.lock().expect("issued").clone()
        }

        /// Run `hook` once while the next token is being issued.
        fn on_next_token(&self, hook: impl FnOnce() + Send + 'static) {
            *self.next_token.lock().expect("next token") = Some(Box::new(hook));
        }
    }

    fn decode_jwt_payload(label: &str, token: &str) -> Value {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let mut parts = token.split('.');
        let _header = parts
            .next()
            .unwrap_or_else(|| panic!("{label}: JWT header"));
        let payload = parts
            .next()
            .unwrap_or_else(|| panic!("{label}: JWT payload"));
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap_or_else(|_| panic!("{label}: base64url JWT payload"));
        serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("{label}: JSON JWT payload"))
    }

    struct AdmittedPass {
        pass: String,
        call_id: String,
        with_party: bool,
    }

    #[derive(Clone, Copy)]
    struct SwapJournalExpectation<'a> {
        call_id: &'a str,
        authority: &'a str,
        target: SwapTarget,
        outcome: &'a str,
        reason: Option<&'a str>,
        withheld_for: Option<&'a str>,
        party: Option<(&'a str, &'a str)>,
        /// The caller acts for a party that the product did not learn.
        party_omitted: bool,
    }

    impl<'a> SwapJournalExpectation<'a> {
        fn for_refusal(
            call_id: &'a str,
            authority: &'a str,
            target: SwapTarget,
            refusal: ExpectedRefusal,
        ) -> Self {
            Self {
                call_id,
                authority,
                target,
                outcome: refusal.outcome,
                reason: Some(refusal.problem.suffix()),
                withheld_for: None,
                party: None,
                party_omitted: false,
            }
        }
    }

    #[derive(Clone, Copy)]
    struct ExpectedRefusal {
        status: StatusCode,
        problem: ProblemKind,
        outcome: &'static str,
    }

    impl ExpectedRefusal {
        const fn new(status: StatusCode, problem: ProblemKind, outcome: &'static str) -> Self {
            Self {
                status,
                problem,
                outcome,
            }
        }

        const CALL_ENDED: Self =
            Self::new(StatusCode::FORBIDDEN, ProblemKind::CallEnded, "refused");
        const EXPIRED: Self = Self::new(StatusCode::UNAUTHORIZED, ProblemKind::Expired, "refused");
        const UNAVAILABLE: Self = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemKind::Unavailable,
            "unavailable",
        );
        const INTERNAL: Self = Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProblemKind::Internal,
            "refused",
        );
        const ACTING_FOR_UNSUPPORTED: Self = Self::new(
            StatusCode::FORBIDDEN,
            ProblemKind::ActingForUnsupported,
            "refused",
        );
    }

    #[derive(Clone, Copy)]
    enum WithholdTrigger {
        ReleasePass,
        EndSession,
    }

    impl WithholdTrigger {
        const fn refusal(self) -> ExpectedRefusal {
            match self {
                Self::ReleasePass => ExpectedRefusal::CALL_ENDED,
                Self::EndSession => ExpectedRefusal::EXPIRED,
            }
        }
    }

    struct WithheldSwapCase<'a> {
        label: &'a str,
        admitted: &'a AdmittedPass,
        authority: &'a str,
        target: SwapTarget,
        trigger: WithholdTrigger,
        party: Option<(&'a str, &'a str)>,
    }

    struct ActingForSwapFixture {
        harness: Harness,
        verifier: CallContextVerifier,
        lines: AuditLines,
        cookie: String,
        subject: String,
        person_bearers: Vec<String>,
        service_server: Option<ServiceTokenServer>,
    }

    impl ActingForSwapFixture {
        fn new() -> Self {
            let config = crate::config::tests::load(&acting_for_swap_runtime())
                .expect("acting-for swap config");
            let (signer, verifier) = signed_swap_keys_for(&config.origin());
            let lines = AuditLines::default();
            let harness = Harness::with_keyed_functions_config(
                config,
                &lines,
                ADMISSION_AUDIT_KEY,
                Some(signer),
                None,
            );
            Self::finish(harness, verifier, lines, None, &CALLER_SWAP_TARGETS)
        }

        async fn with_service_tokens() -> Self {
            Self::with_service_signer(|origin| {
                let (signer, verifier) = signed_swap_keys_for(origin);
                (Some(signer), verifier)
            })
            .await
        }

        async fn with_service_signer(
            build_signer: impl FnOnce(&str) -> (Option<CallContextSigner>, CallContextVerifier),
        ) -> Self {
            let server = ServiceTokenServer::start().await;
            let runtime = acting_for_service_swap_runtime(&server.issuer);
            let config = crate::config::tests::load(&runtime).expect("service swap config");
            let tokens = server.load_tokens(&config);
            let origin = config.origin();
            let (signer, verifier) = build_signer(&origin);
            let lines = AuditLines::default();
            let harness = Harness::with_keyed_functions_config(
                config,
                &lines,
                ADMISSION_AUDIT_KEY,
                signer,
                Some(tokens),
            );
            Self::finish(
                harness,
                verifier,
                lines,
                Some(server),
                &ALL_SERVICE_SWAP_TARGETS,
            )
        }

        fn finish(
            harness: Harness,
            verifier: CallContextVerifier,
            lines: AuditLines,
            service_server: Option<ServiceTokenServer>,
            targets: &[SwapTarget],
        ) -> Self {
            harness
                .clock
                .set_wall_base(wall_time(SYNTHETIC_WALL_SECS, 0));
            let cookie = harness.sign_in("citizen");
            let (_issuer, subject) = harness
                .view(&cookie)
                .map(|view| (view.issuer, view.subject))
                .expect("live person");
            let person_bearers = targets
                .iter()
                .filter_map(|target| {
                    harness
                        .view(&cookie)
                        .and_then(|view| view.access(target.audience))
                })
                .map(|access| {
                    raw_bearer_of("fixture", &access.token.authorization_header_value()).to_owned()
                })
                .collect();
            Self {
                harness,
                verifier,
                lines,
                cookie,
                subject,
                person_bearers,
                service_server,
            }
        }

        fn key(&self) -> SessionKey {
            SessionKey::of_cookie(&self.cookie)
        }

        fn set_party(&self, choice: &ActingForContext) -> String {
            assert!(self.harness.choose(&self.key(), choice.clone()));
            expected_admission_party_reference(ADMISSION_AUDIT_KEY, choice)
        }

        fn clear_party(&self) {
            assert!(self.harness.clear_choice(&self.key()).is_some());
        }

        async fn admit(&self, label: &str, expected_party: Option<(&str, &str)>) -> AdmittedPass {
            let admitted = self.harness.function(&self.cookie, "POST").await;
            assert_eq!(admitted.status, StatusCode::OK, "{label}: admit status");
            let pass = admitted
                .header(crate::wire::CALL_PASS_HEADER)
                .expect("call pass")
                .to_owned();
            let call_id = admitted
                .header(crate::wire::CALL_ID_HEADER)
                .expect("call id")
                .to_owned();
            assert_call_journal_party(
                label,
                &self.lines,
                "function-admit",
                &call_id,
                "ok",
                None,
                expected_party,
            );
            AdmittedPass {
                pass,
                call_id,
                with_party: expected_party.is_some(),
            }
        }

        async fn swap_reply(&self, pass: &str, authority: &str, target: SwapTarget) -> Reply {
            self.harness
                .swap_with_authority(pass, target.target, authority)
                .await
        }

        async fn wait_service_tokens(&self, expected: usize) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if self.lines.responses("service-token").len() >= expected {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("service-token journal writes settled");
            let entries: Vec<Value> = self
                .lines
                .text()
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).expect("json line"))
                .filter(|entry| entry["record"]["action"] == "service-token")
                .collect();
            assert_eq!(
                entries.len(),
                expected * 2,
                "expected {expected} service-token request+response pairs"
            );
            for entry in &entries {
                assert!(
                    entry["record"].get("actingForRegister").is_none()
                        && entry["record"].get("actingForReference").is_none(),
                    "service-token must carry no party members"
                );
            }
        }

        async fn warm_service_token(&self, unchosen: &AdmittedPass, target: SwapTarget) {
            let before_tokens = self.lines.responses("service-token").len();
            let reply = self
                .harness
                .service_swap(&unchosen.pass, target.target)
                .await;
            assert_eq!(reply.status, StatusCode::OK, "warm {}", target.product);
            self.wait_service_tokens(before_tokens + 1).await;
        }

        async fn reap_passes(&self) {
            self.harness.clock.advance(Duration::from_secs(10));
            self.harness.store.reap().await;
            self.harness.ends_settled().await;
        }

        fn assert_end(&self, label: &str, admitted: &AdmittedPass) -> Value {
            assert_call_journal_party(
                label,
                &self.lines,
                "function-end",
                &admitted.call_id,
                "ok",
                None,
                None,
            )
        }

        fn assert_no_leaks(
            &self,
            label: &str,
            sinks: &[(&str, &str)],
            passes: &[&AdmittedPass],
            redacted: &[&str],
        ) {
            let service_bearers = self
                .service_server
                .as_ref()
                .map_or_else(Vec::new, ServiceTokenServer::issued_tokens);
            let mut secrets: Vec<&str> = vec![self.cookie.as_str(), self.subject.as_str()];
            secrets.extend(redacted.iter().copied());
            for admitted in passes {
                secrets.push(admitted.pass.as_str());
                secrets.push(&admitted.pass[admitted.pass.len() - 43..]);
            }
            secrets.extend(self.person_bearers.iter().map(String::as_str));
            secrets.extend(service_bearers.iter().map(String::as_str));
            for (sink, text) in sinks {
                for secret in &secrets {
                    assert!(!secret.is_empty(), "{label}: empty secret canary");
                    assert!(!text.contains(secret), "{label}: {sink} leaked raw value");
                }
            }
        }

        fn assert_swap_entries_after(
            &self,
            label: &str,
            before: usize,
            expected_count: usize,
        ) -> Vec<Value> {
            let mut swaps = Vec::new();
            for line in self.lines.text().lines().skip(before) {
                let entry: Value = serde_json::from_str(line).expect("json line");
                if entry["record"]["action"] == "function-swap" {
                    swaps.push(entry);
                } else {
                    assert_eq!(
                        entry["record"]["action"], "service-token",
                        "{label}: unexpected interleaved audit action"
                    );
                    assert!(
                        entry["record"].get("actingForRegister").is_none()
                            && entry["record"].get("actingForReference").is_none(),
                        "{label}: service-token must carry no party members"
                    );
                }
            }
            assert_eq!(
                swaps.len(),
                expected_count,
                "{label}: expected {expected_count} function-swap entries, got {}",
                swaps.len()
            );
            swaps
        }

        fn assert_swap_pair_records(
            label: &str,
            request: &Value,
            response: &Value,
            expected: SwapJournalExpectation<'_>,
        ) -> String {
            assert_eq!(
                (&request["phase"], &response["phase"]),
                (&json!("request"), &json!("response")),
                "{label}: phases"
            );
            let correlation = request["correlation"]
                .as_str()
                .unwrap_or_else(|| panic!("{label}: correlation must be string"))
                .to_owned();
            assert_eq!(
                response["correlation"].as_str(),
                Some(correlation.as_str()),
                "{label}: matching correlation"
            );
            assert_eq!(
                (
                    response["record"]["outcome"].as_str(),
                    response["record"].get("reason").and_then(Value::as_str),
                ),
                (Some(expected.outcome), expected.reason),
                "{label}: outcome/reason"
            );
            let want_service_role =
                (expected.authority == SERVICE_AUTHORITY).then_some(SERVICE_ROLE);
            let (want_reg, want_ref) = expected.party.map_or((None, None), |(reg, r)| {
                (Some(Value::from(reg)), Some(Value::from(r)))
            });
            for entry in [request, response] {
                let record = &entry["record"];
                assert_eq!(
                    (
                        &record["action"],
                        &record["callId"],
                        &record["authority"],
                        record.get("serviceRole").and_then(Value::as_str),
                        &record["module"],
                        &record["product"],
                    ),
                    (
                        &json!("function-swap"),
                        &json!(expected.call_id),
                        &json!(expected.authority),
                        want_service_role,
                        &json!(expected.target.product),
                        &json!(expected.target.product),
                    ),
                    "{label}: swap record identity"
                );
                assert_eq!(
                    record.get("credentialWithheldFor").and_then(Value::as_str),
                    expected.withheld_for,
                    "{label}: credentialWithheldFor"
                );
                assert_eq!(
                    (
                        record.get("actingForRegister"),
                        record.get("actingForReference"),
                    ),
                    (want_reg.as_ref(), want_ref.as_ref()),
                    "{label}: party members"
                );
                assert_eq!(
                    record.get("actingForOmitted"),
                    expected.party_omitted.then_some(&json!(true)),
                    "{label}: omitted party"
                );
            }
            correlation
        }

        fn assert_latest_swap_pair(
            &self,
            label: &str,
            before: usize,
            expected: SwapJournalExpectation<'_>,
        ) {
            let entries = self.assert_swap_entries_after(label, before, 2);
            let [request, response] = entries.as_slice() else {
                unreachable!();
            };
            Self::assert_swap_pair_records(label, request, response, expected);
        }

        fn assert_swap_refusal_reply(label: &str, reply: &Reply, refusal: ExpectedRefusal) {
            assert_eq!(reply.status, refusal.status, "{label}: refusal status");
            for (name, value) in [
                ("content-type", "application/problem+json"),
                ("cache-control", "no-store"),
                (ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE),
            ] {
                assert_eq!(reply.header(name), Some(value), "{label}: {name}");
            }
            for name in [
                header::LOCATION.as_str(),
                header::AUTHORIZATION.as_str(),
                TXN_TOKEN_HEADER,
                ACTING_FOR_HEADER,
                ACTING_FOR_ACTOR_HEADER,
                TRACEPARENT_HEADER,
                "x-envoy-auth-headers-to-remove",
            ] {
                assert_eq!(
                    reply.headers.get_all(name).iter().count(),
                    0,
                    "{label}: refusal must omit {name}"
                );
            }
            let body: Value = serde_json::from_slice(&reply.body)
                .unwrap_or_else(|_| panic!("{label}: problem body must be JSON"));
            assert_eq!(
                (&body["code"], &body["type"], &body["status"]),
                (
                    &json!(refusal.problem.code()),
                    &json!(refusal.problem.type_uri()),
                    &json!(refusal.status.as_u16()),
                ),
                "{label}: problem body"
            );
            assert!(
                body["title"].as_str().is_some_and(|t| !t.is_empty()),
                "{label}: title"
            );
        }

        async fn assert_allowed_swap_with_authority(
            &self,
            label: &str,
            admitted: &AdmittedPass,
            authority: &str,
            target: SwapTarget,
            expected: Option<(&ActingForContext, &str)>,
        ) {
            let before = self.lines.text().lines().count();
            let reply = self.swap_reply(&admitted.pass, authority, target).await;
            assert_eq!(reply.status, StatusCode::OK, "{label}: swap status");
            assert_eq!(
                reply.headers.get_all(header::AUTHORIZATION).iter().count(),
                1,
                "{label}: authorization count"
            );
            let actual_auth = reply.authorization().expect("authorization");
            let raw_bearer = raw_bearer_of(label, &actual_auth).to_owned();
            if authority == CALLER_AUTHORITY {
                let expected_auth = self.harness.bearer(&self.cookie, target.audience);
                assert!(actual_auth == expected_auth, "{label}: person bearer");
            } else {
                let claims = decode_jwt_payload(label, &raw_bearer);
                assert_eq!(
                    claims["aud"].as_str(),
                    Some(target.audience),
                    "{label}: service token aud"
                );
                assert_eq!(
                    claims["client_id"].as_str(),
                    Some(SERVICE_CLIENT),
                    "{label}: service token client_id"
                );
                if let Some(person_access) = self
                    .harness
                    .view(&self.cookie)
                    .and_then(|view| view.access(target.audience))
                {
                    assert!(
                        actual_auth != person_access.token.authorization_header_value(),
                        "{label}: service swap must not return person bearer"
                    );
                }
            }

            if authority == CALLER_AUTHORITY {
                if let Some((choice, _)) = expected {
                    assert_signed_party_allow_context_headers(
                        label,
                        &reply.headers,
                        &choice.party,
                        ORDINARY_SWAP_UNRELATED_REMOVES,
                    );
                } else {
                    assert_signed_allow_context_headers(
                        label,
                        &reply.headers,
                        ORDINARY_SWAP_UNRELATED_REMOVES,
                    );
                }
            } else {
                assert_signed_allow_context_headers(
                    label,
                    &reply.headers,
                    ORDINARY_SWAP_UNRELATED_REMOVES,
                );
                assert_unseen_caller_context_headers_overwritten_or_removed(
                    label,
                    &reply.headers,
                    &[TXN_TOKEN_HEADER],
                    ORDINARY_SWAP_UNRELATED_REMOVES,
                );
            }

            let txn_token = reply.header(TXN_TOKEN_HEADER).expect("txn-token");
            let verified = self
                .verifier
                .verify_token_at(txn_token, target.audience, &raw_bearer, SYNTHETIC_WALL_SECS)
                .unwrap_or_else(|err| panic!("{label}: verify failed ({})", err.reason()));
            assert_eq!(
                self.verifier.verify_token_at(
                    txn_token,
                    target.audience,
                    "other-bearer",
                    SYNTHETIC_WALL_SECS,
                ),
                Err(CallContextVerificationError::AccessTokenHashMismatch),
                "{label}: ath binding"
            );
            assert_eq!(verified.call_id, admitted.call_id, "{label}: txn");
            assert_eq!(verified.audience, target.audience, "{label}: audience");
            assert_eq!(
                verified.caller_kind(),
                CallContextCallerKind::Person,
                "{label}: callerKind"
            );
            assert_eq!(verified.via(), CallVia::Page, "{label}: via");
            assert_eq!(
                verified.service_role.as_deref(),
                (authority == SERVICE_AUTHORITY).then_some(SERVICE_ROLE),
                "{label}: serviceRole"
            );

            let flow = target.product == "flow";
            assert_eq!(verified.context_id.is_some(), flow, "{label}: jti");
            let named = verified.person().expect("person");
            assert_eq!(
                named.sign_in_external,
                flow.then_some(false),
                "{label}: signInExternal"
            );
            assert_eq!(
                named.product_issuer.as_ref(),
                flow.then_some(&named.sign_in_issuer),
                "{label}: productIssuer"
            );

            let expected_choice = expected.map(|(choice, _)| choice);
            assert!(
                verified.acting_for.as_ref() == expected_choice,
                "{label}: tctx.actingFor mismatch"
            );
            if authority == CALLER_AUTHORITY {
                assert!(
                    verified.match_acting_for_header(&reply.headers, PERSON) == Ok(expected_choice),
                    "{label}: Registry-Acting-For parity failed"
                );
                if expected.is_some() && target.audience != PERSON {
                    assert!(
                        verified.match_acting_for_header(&reply.headers, target.audience)
                            == Err(CallContextVerificationError::ActingForRegisterMismatch),
                        "{label}: register must stay BReg audience"
                    );
                }
            }

            self.assert_latest_swap_pair(
                label,
                before,
                SwapJournalExpectation {
                    call_id: &admitted.call_id,
                    authority,
                    target,
                    outcome: "ok",
                    reason: None,
                    withheld_for: None,
                    party: expected
                        .map(|(choice, reference)| (choice.register.as_str(), reference)),
                    party_omitted: authority == SERVICE_AUTHORITY
                        && admitted.with_party
                        && expected.is_none(),
                },
            );
        }

        async fn assert_allowed_swap(
            &self,
            label: &str,
            admitted: &AdmittedPass,
            target: SwapTarget,
            expected: Option<(&ActingForContext, &str)>,
        ) {
            self.assert_allowed_swap_with_authority(
                label,
                admitted,
                CALLER_AUTHORITY,
                target,
                expected,
            )
            .await;
        }

        async fn assert_allowed_service_swap(
            &self,
            label: &str,
            admitted: &AdmittedPass,
            target: SwapTarget,
            expected: Option<(&ActingForContext, &str)>,
        ) {
            self.assert_allowed_swap_with_authority(
                label,
                admitted,
                SERVICE_AUTHORITY,
                target,
                expected,
            )
            .await;
        }

        async fn assert_unsupported_swap_refused(
            &self,
            label: &str,
            admitted: &AdmittedPass,
            target: SwapTarget,
            redacted: &[&str],
        ) {
            captured_logs();
            let before = self.lines.text().lines().count();
            let reply = self.harness.swap(&admitted.pass, target.target).await;
            let refusal = ExpectedRefusal::ACTING_FOR_UNSUPPORTED;
            Self::assert_swap_refusal_reply(label, &reply, refusal);

            let body_text = std::str::from_utf8(&reply.body)
                .unwrap_or_else(|_| panic!("{label}: problem body must be UTF-8"));
            let logs = captured_logs();
            self.assert_no_leaks(
                label,
                &[("body", body_text), ("logs", &logs)],
                &[admitted],
                redacted,
            );
            self.assert_latest_swap_pair(
                label,
                before,
                SwapJournalExpectation::for_refusal(
                    &admitted.call_id,
                    CALLER_AUTHORITY,
                    target,
                    refusal,
                ),
            );
        }

        /// The R4 pair after `before`: the allowed swap record, then the
        /// linked record that withholds its credential for `refusal`.
        fn assert_withheld_pair_after(
            &self,
            label: &str,
            before: usize,
            ok_expected: SwapJournalExpectation<'_>,
            refusal: ExpectedRefusal,
        ) {
            let entries = self.assert_swap_entries_after(label, before, 4);
            let [ok_req, ok_resp, withheld_req, withheld_resp] = entries.as_slice() else {
                unreachable!();
            };
            let auth_corr = Self::assert_swap_pair_records(
                &format!("{label} ok"),
                ok_req,
                ok_resp,
                ok_expected,
            );
            let withheld_corr = Self::assert_swap_pair_records(
                &format!("{label} withheld"),
                withheld_req,
                withheld_resp,
                SwapJournalExpectation {
                    outcome: refusal.outcome,
                    reason: Some(refusal.problem.suffix()),
                    withheld_for: Some(&auth_corr),
                    ..ok_expected
                },
            );
            assert_ne!(
                auth_corr, withheld_corr,
                "{label}: withheld record must have distinct correlation"
            );
        }

        async fn assert_withheld_swap(&self, case: WithheldSwapCase<'_>, redacted: &[&str]) {
            captured_logs();
            let before = self.lines.text().lines().count();
            match case.trigger {
                WithholdTrigger::ReleasePass => {
                    let passes = self.harness.checker.passes().clone();
                    let release_pass = case.admitted.pass.clone();
                    self.lines
                        .on_next_write(move || assert!(passes.release(&release_pass)));
                }
                WithholdTrigger::EndSession => {
                    let store = self.harness.store.clone();
                    let key = self.key();
                    self.lines.on_next_write(move || {
                        assert!(at_once(store.remove(&key)).expect("store").is_some());
                    });
                }
            }
            let refusal = case.trigger.refusal();
            let reply = self
                .swap_reply(&case.admitted.pass, case.authority, case.target)
                .await;
            Self::assert_swap_refusal_reply(case.label, &reply, refusal);

            self.assert_withheld_pair_after(
                case.label,
                before,
                SwapJournalExpectation {
                    call_id: &case.admitted.call_id,
                    authority: case.authority,
                    target: case.target,
                    outcome: "ok",
                    reason: None,
                    withheld_for: None,
                    party: case.party,
                    party_omitted: case.authority == SERVICE_AUTHORITY
                        && case.admitted.with_party
                        && case.party.is_none(),
                },
                refusal,
            );

            let body_text = std::str::from_utf8(&reply.body)
                .unwrap_or_else(|_| panic!("{}: problem body must be UTF-8", case.label));
            let logs = captured_logs();
            self.assert_no_leaks(
                case.label,
                &[("body", body_text), ("logs", &logs)],
                &[case.admitted],
                redacted,
            );
        }

        async fn assert_signing_refusal_swap(
            &self,
            label: &str,
            admitted: &AdmittedPass,
            (authority, target): (&str, SwapTarget),
            refusal: ExpectedRefusal,
            redacted: &[&str],
        ) {
            captured_logs();
            let before = self.lines.text().lines().count();
            let reply = self.swap_reply(&admitted.pass, authority, target).await;
            Self::assert_swap_refusal_reply(label, &reply, refusal);

            let entries = self.assert_swap_entries_after(label, before, 2);
            assert!(
                entries
                    .iter()
                    .all(|entry| entry["record"]["outcome"] != "ok"),
                "{label}: signing refusal must record no allowed swap"
            );
            let [request, response] = entries.as_slice() else {
                unreachable!();
            };
            Self::assert_swap_pair_records(
                label,
                request,
                response,
                SwapJournalExpectation::for_refusal(&admitted.call_id, authority, target, refusal),
            );

            let body_text = std::str::from_utf8(&reply.body)
                .unwrap_or_else(|_| panic!("{label}: problem body must be UTF-8"));
            let logs = captured_logs();
            self.assert_no_leaks(
                label,
                &[("body", body_text), ("logs", &logs)],
                &[admitted],
                redacted,
            );
        }

        fn assert_end_refused_swaps(end: &Value, refused_modules: &[&str]) {
            let swaps = end["swaps"].as_object().expect("swaps object");
            for (module, counts) in swaps {
                let expected = if refused_modules.contains(&module.as_str()) {
                    json!({"ok": 0, "refused": 1})
                } else {
                    json!({"ok": 0, "refused": 0})
                };
                assert_eq!(counts, &expected, "end swaps for {module}");
            }
            for module in refused_modules {
                assert!(
                    swaps.contains_key(*module),
                    "missing end swaps for {module}"
                );
            }
        }

        fn assert_journal_redacted(&self, passes: &[&AdmittedPass], redacted: &[&str]) {
            let raw = self.lines.text();
            let mut all = vec![SIGNING_PROVIDER_ERROR_CANARY];
            all.extend_from_slice(redacted);
            self.assert_no_leaks("journal", &[("journal", &raw)], passes, &all);
        }
    }

    #[tokio::test]
    async fn pass_admitted_before_a_clear_still_carries_the_party() {
        let fx = ActingForSwapFixture::new();
        let first = direct_party_choice();
        let second = ActingForContext {
            register: PERSON.to_owned(),
            party: SECOND_PARTY.to_owned(),
        };

        // 1. Admit passes across party set, replacement, and clear.
        let first_ref = fx.set_party(&first);
        let first_pass = fx.admit("admit-first", Some((PERSON, &first_ref))).await;
        let second_ref = fx.set_party(&second);
        assert_ne!(first_ref, second_ref, "distinct parties need distinct refs");
        let second_pass = fx.admit("admit-second", Some((PERSON, &second_ref))).await;
        fx.clear_party();
        let cleared_pass = fx.admit("admit-cleared", None).await;

        // 2. After clear, earlier passes keep their snapshotted parties.
        for (name, admitted, choice, reference) in [
            ("first", &first_pass, &first, first_ref.as_str()),
            ("second", &second_pass, &second, second_ref.as_str()),
        ] {
            for target in [SWAP_BREG, SWAP_DOCUMENTS] {
                fx.assert_allowed_swap(
                    &format!("{name}-after-clear-{}", target.product),
                    admitted,
                    target,
                    Some((choice, reference)),
                )
                .await;
            }
        }

        // 3. Re-setting the first party leaves the cleared pass unchosen and
        // the second pass pinned to the second party.
        let _ = fx.set_party(&first);
        for target in [SWAP_BREG, SWAP_DOCUMENTS] {
            fx.assert_allowed_swap(
                &format!("cleared-after-reset-{}", target.product),
                &cleared_pass,
                target,
                None,
            )
            .await;
        }
        fx.assert_allowed_swap(
            "second-after-reset-breg",
            &second_pass,
            SWAP_BREG,
            Some((&second, second_ref.as_str())),
        )
        .await;

        fx.reap_passes().await;
        for (label, admitted) in [
            ("first-end", &first_pass),
            ("second-end", &second_pass),
            ("cleared-end", &cleared_pass),
        ] {
            fx.assert_end(label, admitted);
        }
        fx.assert_journal_redacted(
            &[&first_pass, &second_pass, &cleared_pass],
            &[DIRECT_PARTY, SECOND_PARTY],
        );
    }

    #[tokio::test]
    async fn function_swap_names_the_party_only_when_signed_into_the_context() {
        let fx = ActingForSwapFixture::new();
        let choice = direct_party_choice();
        let expected_ref = fx.set_party(&choice);
        let party_pass = fx.admit("party-admit", Some((PERSON, &expected_ref))).await;

        // Allowed asCaller swaps to breg/documents carry and journal the party;
        // unsupported destinations refuse without it.
        for target in [SWAP_BREG, SWAP_DOCUMENTS] {
            fx.assert_allowed_swap(
                &format!("as-caller-{}", target.product),
                &party_pass,
                target,
                Some((&choice, &expected_ref)),
            )
            .await;
        }
        let target = SWAP_BOOKING;
        fx.assert_unsupported_swap_refused(
            &format!("as-caller-{}", target.product),
            &party_pass,
            target,
            &[DIRECT_PARTY],
        )
        .await;

        // Control pass without a party reaches every declared module cleanly.
        fx.clear_party();
        let unchosen_pass = fx.admit("unchosen-admit", None).await;
        for target in CALLER_SWAP_TARGETS {
            fx.assert_allowed_swap(
                &format!("unchosen-{}", target.product),
                &unchosen_pass,
                target,
                None,
            )
            .await;
        }

        fx.reap_passes().await;
        assert_eq!(
            fx.assert_end("party-end", &party_pass)["swaps"],
            json!({
                "breg": {"ok": 1, "refused": 0},
                "documents": {"ok": 1, "refused": 0},
                "booking": {"ok": 0, "refused": 1},
            })
        );
        assert_eq!(
            fx.assert_end("unchosen-end", &unchosen_pass)["swaps"],
            json!({
                "breg": {"ok": 1, "refused": 0},
                "documents": {"ok": 1, "refused": 0},
                "booking": {"ok": 1, "refused": 0},
            })
        );
        fx.assert_journal_redacted(&[&party_pass, &unchosen_pass], &[DIRECT_PARTY]);
    }

    #[tokio::test]
    async fn chosen_party_as_caller_swap_to_unsupported_module_is_refused_before_forwarding() {
        let fx = ActingForSwapFixture::new();

        // 1. Control without a party allows Booking.
        let unchosen_pass = fx.admit("unchosen-admit", None).await;
        let target = SWAP_BOOKING;
        fx.assert_allowed_swap(
            &format!("control-{}", target.product),
            &unchosen_pass,
            target,
            None,
        )
        .await;

        // 2. Pass admitted with a party still refuses Booking
        // even after the session clears its choice, writing one refused swap
        // with acting-for.unsupported and no party members.
        let choice = direct_party_choice();
        let expected_ref = fx.set_party(&choice);
        let party_pass = fx.admit("party-admit", Some((PERSON, &expected_ref))).await;
        fx.clear_party();

        let target = SWAP_BOOKING;
        fx.assert_unsupported_swap_refused(
            &format!("refused-{}", target.product),
            &party_pass,
            target,
            &[DIRECT_PARTY],
        )
        .await;

        fx.reap_passes().await;
        assert_eq!(
            fx.assert_end("refused-party-end", &party_pass)["swaps"],
            json!({
                "breg": {"ok": 0, "refused": 0},
                "documents": {"ok": 0, "refused": 0},
                "booking": {"ok": 0, "refused": 1},
            })
        );
        fx.assert_journal_redacted(&[&unchosen_pass, &party_pass], &[DIRECT_PARTY]);
    }

    #[tokio::test]
    async fn service_swap_carries_the_party_to_flow_alone() {
        assert_all_callable_products_covered(&ALL_SERVICE_SWAP_TARGETS);
        let fx = ActingForSwapFixture::with_service_tokens().await;

        // 1. No-choice control pass: every supported asService product
        // forwards without a party in context, headers,
        // or journal.
        let unchosen_pass = fx.admit("unchosen-admit", None).await;
        for target in ALL_SERVICE_SWAP_TARGETS {
            fx.assert_allowed_service_swap(
                &format!("unchosen-as-service-{}", target.product),
                &unchosen_pass,
                target,
                None,
            )
            .await;
        }
        fx.wait_service_tokens(ALL_SERVICE_SWAP_TARGETS.len()).await;

        // 2. Party-holding pass: every asService product but Flow
        // (including breg and documents) forwards without a party in context
        // or headers, and the journal says that the party was left out. Flow
        // gets the party in context and journal, and no header.
        let choice = direct_party_choice();
        let expected_ref = fx.set_party(&choice);
        let party_pass = fx.admit("party-admit", Some((PERSON, &expected_ref))).await;
        for target in &ALL_SERVICE_SWAP_TARGETS {
            fx.assert_allowed_service_swap(
                &format!("party-as-service-{}", target.product),
                &party_pass,
                *target,
                (target.product == "flow").then_some((&choice, expected_ref.as_str())),
            )
            .await;
        }

        fx.clear_party();
        fx.assert_allowed_service_swap("party-after-clear-breg", &party_pass, SWAP_BREG, None)
            .await;

        fx.reap_passes().await;
        assert_eq!(
            fx.assert_end("party-end", &party_pass)["swaps"],
            json!({
                "adapter": {"ok": 1, "refused": 0},
                "breg": {"ok": 2, "refused": 0},
                "casework": {"ok": 1, "refused": 0},
                "documents": {"ok": 1, "refused": 0},
                "evidence": {"ok": 1, "refused": 0},
                "notifications": {"ok": 1, "refused": 0},
                "document-generation": {"ok": 1, "refused": 0},
                "booking": {"ok": 1, "refused": 0},
                "flow": {"ok": 1, "refused": 0},
            })
        );
        assert_eq!(
            fx.assert_end("unchosen-end", &unchosen_pass)["swaps"],
            json!({
                "adapter": {"ok": 1, "refused": 0},
                "breg": {"ok": 1, "refused": 0},
                "casework": {"ok": 1, "refused": 0},
                "documents": {"ok": 1, "refused": 0},
                "evidence": {"ok": 1, "refused": 0},
                "notifications": {"ok": 1, "refused": 0},
                "document-generation": {"ok": 1, "refused": 0},
                "booking": {"ok": 1, "refused": 0},
                "flow": {"ok": 1, "refused": 0},
            })
        );
        fx.assert_journal_redacted(&[&party_pass, &unchosen_pass], &[DIRECT_PARTY]);
    }

    #[tokio::test]
    async fn every_context_for_flow_has_its_own_identifier_and_names_an_external_sign_in() {
        let fx = ActingForSwapFixture::with_service_tokens().await;
        let pass = fx.admit("flow-admit", None).await;
        let mut identifiers = std::collections::BTreeSet::new();
        for _ in 0..2 {
            let reply = fx
                .swap_reply(&pass.pass, SERVICE_AUTHORITY, SWAP_FLOW)
                .await;
            assert_eq!(reply.status, StatusCode::OK);
            let authorization = reply.authorization().expect("authorization");
            let verified = fx
                .verifier
                .verify_token_at(
                    reply.header(TXN_TOKEN_HEADER).expect("txn-token"),
                    FLOW,
                    raw_bearer_of("flow", &authorization),
                    SYNTHETIC_WALL_SECS,
                )
                .expect("a context for Flow");
            assert_eq!(verified.call_id, pass.call_id);
            identifiers.insert(verified.context_id.expect("jti"));
        }
        assert_eq!(identifiers.len(), 2, "one identifier for each context");

        let mut live = fx.harness.view(&fx.cookie).expect("live session");
        live.external = true;
        live.issuer = "https://provider.example".to_owned();
        let details = |product, live| {
            swap_details(product, live, "https://products.example")
                .unwrap_or_else(|_| panic!("details for a swap"))
        };
        let external = details(Some(ModuleProduct::Flow), Some(&live));
        assert_eq!(external.sign_in_external, Some(true));
        // The provider's name is signed as such, never as the products' own.
        assert_eq!(
            external.product_issuer.as_deref(),
            Some("https://products.example")
        );
        // A caller without a sign-in still gets an identifier.
        let service = details(Some(ModuleProduct::Flow), None);
        assert!(service.context_id.is_some() && service.sign_in_external.is_none());
        assert!(service.product_issuer.is_none());
        assert_eq!(
            details(Some(ModuleProduct::Breg), Some(&live)),
            CallContextDetails::default()
        );
    }

    #[tokio::test]
    async fn withheld_party_swap_journals_same_keyed_pair_on_ok_and_withheld() {
        let fx = ActingForSwapFixture::with_service_tokens().await;
        let choice = direct_party_choice();

        // Warm service token cache so on_next_write hooks deterministically fire
        // on the function-swap allowed audit write rather than service-token.
        let control_pass = fx.admit("control-admit", None).await;
        fx.warm_service_token(&control_pass, SWAP_BREG).await;
        fx.warm_service_token(&control_pass, SWAP_FLOW).await;

        let expected_ref = fx.set_party(&choice);
        let service_breg_pass = fx
            .admit("service-breg-admit", Some((PERSON, &expected_ref)))
            .await;
        let service_flow_pass = fx
            .admit("service-flow-admit", Some((PERSON, &expected_ref)))
            .await;
        let caller_breg_pass = fx
            .admit("caller-breg-admit", Some((PERSON, &expected_ref)))
            .await;
        let session_end_pass = fx
            .admit("session-end-admit", Some((PERSON, &expected_ref)))
            .await;

        let party = Some((PERSON, expected_ref.as_str()));
        // Controls without a signed party omit party members on both ok and
        // linked credentialWithheldFor pairs; signed party swaps carry them,
        // and a party left out of a service swap is named as left out on both.
        for (label, admitted, authority, target, trigger, expected_party) in [
            (
                "control-documents-pass-released",
                &control_pass,
                CALLER_AUTHORITY,
                SWAP_DOCUMENTS,
                WithholdTrigger::ReleasePass,
                None,
            ),
            (
                "service-breg-party-pass-released",
                &service_breg_pass,
                SERVICE_AUTHORITY,
                SWAP_BREG,
                WithholdTrigger::ReleasePass,
                None,
            ),
            (
                "service-flow-party-pass-released",
                &service_flow_pass,
                SERVICE_AUTHORITY,
                SWAP_FLOW,
                WithholdTrigger::ReleasePass,
                party,
            ),
            (
                "caller-breg-pass-released",
                &caller_breg_pass,
                CALLER_AUTHORITY,
                SWAP_BREG,
                WithholdTrigger::ReleasePass,
                party,
            ),
            (
                "caller-documents-session-ended",
                &session_end_pass,
                CALLER_AUTHORITY,
                SWAP_DOCUMENTS,
                WithholdTrigger::EndSession,
                party,
            ),
        ] {
            fx.assert_withheld_swap(
                WithheldSwapCase {
                    label,
                    admitted,
                    authority,
                    target,
                    trigger,
                    party: expected_party,
                },
                &[DIRECT_PARTY],
            )
            .await;
        }

        fx.reap_passes().await;
        for (label, admitted) in [
            ("caller-breg-end", &caller_breg_pass),
            ("service-breg-end", &service_breg_pass),
            ("service-flow-end", &service_flow_pass),
            ("control-end", &control_pass),
            ("session-end", &session_end_pass),
        ] {
            fx.assert_end(label, admitted);
        }
        fx.assert_journal_redacted(
            &[
                &caller_breg_pass,
                &service_breg_pass,
                &service_flow_pass,
                &control_pass,
                &session_end_pass,
            ],
            &[DIRECT_PARTY],
        );
    }

    #[tokio::test]
    async fn signing_failure_with_party_omits_party_and_credentials_from_refusal() {
        const BAD_PARTY_CANARY: &str = "not-a-valid-uuid-canary";

        enum SigningFailureSetup {
            Provider {
                readiness: KeyReadiness,
                expected_calls: usize,
            },
            AbsentSigner,
            InvalidParty(&'static str),
        }

        // 1. Provider not ready / failure (503 session.unavailable), absent
        // signer (500 session.internal), and invalid party input (500
        // session.internal): no allowed row, no party on refusal row, no
        // credentials, no canary leak.
        let door_cases = [
            (
                "provider-not-ready",
                SigningFailureSetup::Provider {
                    readiness: KeyReadiness::NotReady,
                    expected_calls: 0,
                },
                ExpectedRefusal::UNAVAILABLE,
            ),
            (
                "provider-fails",
                SigningFailureSetup::Provider {
                    readiness: KeyReadiness::Ready,
                    expected_calls: 2,
                },
                ExpectedRefusal::UNAVAILABLE,
            ),
            (
                "absent-signer",
                SigningFailureSetup::AbsentSigner,
                ExpectedRefusal::INTERNAL,
            ),
            (
                "invalid-party",
                SigningFailureSetup::InvalidParty(BAD_PARTY_CANARY),
                ExpectedRefusal::INTERNAL,
            ),
        ];

        for (label, setup, refusal) in door_cases {
            let (fx, choice, provider_check, redacted) = match setup {
                SigningFailureSetup::Provider {
                    readiness,
                    expected_calls,
                } => {
                    let provider = Arc::new(FailingSigningProvider::new(readiness));
                    let key_id = provider.key_id().to_owned();
                    let provider_for_signer = provider.clone();
                    let fx = ActingForSwapFixture::with_service_signer(|origin| {
                        let signer = CallContextSigner::new(origin, provider_for_signer)
                            .expect("failing call context signer");
                        let (_unused, verifier) = signed_swap_keys_for(origin);
                        (Some(signer), verifier)
                    })
                    .await;
                    (
                        fx,
                        direct_party_choice(),
                        Some((provider, expected_calls)),
                        vec![
                            DIRECT_PARTY.to_owned(),
                            key_id,
                            SIGNING_PROVIDER_ERROR_CANARY.to_owned(),
                        ],
                    )
                }
                SigningFailureSetup::AbsentSigner => {
                    let fx = ActingForSwapFixture::with_service_signer(|origin| {
                        let (_unused, verifier) = signed_swap_keys_for(origin);
                        (None, verifier)
                    })
                    .await;
                    (
                        fx,
                        direct_party_choice(),
                        None,
                        vec![DIRECT_PARTY.to_owned()],
                    )
                }
                SigningFailureSetup::InvalidParty(bad_party) => {
                    let fx = ActingForSwapFixture::with_service_tokens().await;
                    let bad_choice = ActingForContext {
                        register: PERSON.to_owned(),
                        party: bad_party.to_owned(),
                    };
                    (fx, bad_choice, None, vec![bad_party.to_owned()])
                }
            };

            let redacted_refs: Vec<&str> = redacted.iter().map(String::as_str).collect();
            let expected_ref = fx.set_party(&choice);
            let admitted = fx.admit(label, Some((PERSON, &expected_ref))).await;

            for (authority, target) in PARTY_SIGNING_TARGETS {
                let swap_label = format!("{label}-{authority}-{}", target.product);
                fx.assert_signing_refusal_swap(
                    &swap_label,
                    &admitted,
                    (authority, target),
                    refusal,
                    &redacted_refs,
                )
                .await;
            }
            if let Some((provider, expected_calls)) = provider_check {
                assert_eq!(provider.calls(), expected_calls, "{label}: sign calls");
            }
            fx.reap_passes().await;
            ActingForSwapFixture::assert_end_refused_swaps(
                &fx.assert_end(&format!("{label}-end"), &admitted),
                &["breg", "documents"],
            );
            fx.assert_journal_redacted(&[&admitted], &redacted_refs);
        }

        // 2. Pass deadline at signing (prior to allowed record): refusal omits
        // party members and credentials. A session that ends after the swap's
        // read is found after the audit: the allowed and withheld pair keep
        // the signed party and withhold the credential.
        let choice = direct_party_choice();
        for (kind_label, expire_pass, refusal) in [
            ("deadline-at-signing", true, ExpectedRefusal::CALL_ENDED),
            ("session-ended-at-signing", false, ExpectedRefusal::EXPIRED),
        ] {
            for (authority, target) in PARTY_SIGNING_TARGETS {
                let label = format!("{authority}-{}-{kind_label}", target.product);
                let fx = ActingForSwapFixture::with_service_tokens().await;
                let expected_ref = fx.set_party(&choice);
                let admitted = fx.admit(&label, Some((PERSON, &expected_ref))).await;
                let grant = fx
                    .harness
                    .checker
                    .passes()
                    .find(&admitted.pass)
                    .expect("live pass");
                let module = fx
                    .harness
                    .config
                    .modules
                    .iter()
                    .find(|module| module.id.as_str() == target.product)
                    .expect("target module");
                let mut headers = HeaderMap::new();
                headers.insert(
                    FUNCTION_AUTHORITY_HEADER,
                    HeaderValue::from_static(authority),
                );
                let facts = swap_facts(&grant, &Method::GET, Some(module), "/items", &headers);
                let handoff = SwapHandoff {
                    grant: &grant,
                    audience: target.audience,
                    service_role: (authority == SERVICE_AUTHORITY).then_some(SERVICE_ROLE),
                };
                let token = BearerToken::new("synthetic-signing-refusal-bearer").expect("token");
                let live = fx.harness.view(&fx.cookie);
                if expire_pass {
                    fx.harness.clock.advance(Duration::from_secs(10));
                } else {
                    assert!(fx.harness.end(&fx.cookie).is_some());
                }

                captured_logs();
                let before = fx.lines.text().lines().count();
                let (answer, counted) = fx
                    .harness
                    .checker
                    .record_swap(
                        &handoff,
                        live.as_ref(),
                        module.product,
                        &admitted.pass,
                        facts,
                        Decision::allow(Some(token)),
                    )
                    .await;
                assert!(matches!(counted, Counted::Refused), "{label}: counted");
                let response = reply(answer.into_response()).await;
                ActingForSwapFixture::assert_swap_refusal_reply(&label, &response, refusal);
                if expire_pass {
                    fx.assert_latest_swap_pair(
                        &label,
                        before,
                        SwapJournalExpectation::for_refusal(
                            &admitted.call_id,
                            authority,
                            target,
                            refusal,
                        ),
                    );
                } else {
                    // Signing uses the swap's earlier read, so a session that
                    // ended since is found after the audit: the allowed record
                    // and its linked withheld record, both naming the party.
                    fx.assert_withheld_pair_after(
                        &label,
                        before,
                        SwapJournalExpectation {
                            call_id: &admitted.call_id,
                            authority,
                            target,
                            outcome: "ok",
                            reason: None,
                            withheld_for: None,
                            party: Some((PERSON, &expected_ref)),
                            party_omitted: false,
                        },
                        refusal,
                    );
                }
                let body_text = std::str::from_utf8(&response.body).expect("utf-8 body");
                let logs = captured_logs();
                fx.assert_no_leaks(
                    &label,
                    &[("body", body_text), ("logs", &logs)],
                    &[&admitted],
                    &["synthetic-signing-refusal-bearer", DIRECT_PARTY],
                );
                fx.reap_passes().await;
                fx.assert_end(&format!("{label}-end"), &admitted);
                fx.assert_journal_redacted(&[&admitted], &[DIRECT_PARTY]);
            }
        }
    }
}
