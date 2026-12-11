// SPDX-License-Identifier: Apache-2.0

//! Admission for the gateway's separate bearer-authenticated function check.

use std::{sync::Arc, time::Duration};

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, Method},
    response::Response,
    routing::get,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use registry_platform_httputil::PeerPolicy;
use registry_platform_oidc::{Audience, JwksFetcher, TokenVerifier, TokenVerifierConfig};
use serde_json::json;
use tokio::time::{timeout_at, Instant};

use super::{
    clean_path, header_value, healthy, random_call_id, random_hex, readiness, single_header,
    CallHeaders, Checker, Decision, MintedPass,
};
use crate::config::{FunctionConfig, RuntimeConfig, MACHINE_FUNCTIONS_PREFIX};
use crate::grants::Grants;
use crate::issuer::{jwt_claims, ID_TOKEN_ALGORITHMS};
use crate::journal::{Action, CallFacts, Outcome};
use crate::pass::{MintError, PassGrant, PassHolder, RunCorrelation};
use crate::wire::{ProblemKind, CALL_RUN_HEADERS, IDEMPOTENCY_KEY_HEADER, RUN_HEADERS};

pub(crate) const MACHINE_CHECK_PREFIX: &str = "/machine";

#[derive(Clone)]
pub(crate) struct MachineVerifier {
    verifier: TokenVerifier,
    peer: PeerPolicy,
}

impl MachineVerifier {
    pub(crate) fn new(
        config: &RuntimeConfig,
        jwks: Arc<JwksFetcher>,
        peer: PeerPolicy,
    ) -> Option<Self> {
        let audience = config.machine_audience()?;
        let clients = config
            .functions()
            .iter()
            .flat_map(FunctionConfig::machine_clients)
            .map(|client| client.as_str().to_owned())
            .collect::<std::collections::BTreeSet<_>>();
        Some(Self {
            verifier: TokenVerifier::new(
                TokenVerifierConfig::access_token_profile(
                    config.issuer.id.as_str(),
                    vec![audience.to_owned()],
                    ID_TOKEN_ALGORITHMS.to_vec(),
                    vec!["at+jwt".to_owned()],
                )
                .with_allowed_clients(clients.into_iter().collect())
                .with_max_token_lifetime(Some(Duration::from_secs(330)))
                .with_leeway(Duration::from_secs(30)),
                jwks,
            ),
            peer,
        })
    }

    async fn authenticate(&self, config: &RuntimeConfig, token: &str) -> Option<VerifiedMachine> {
        // The shared access-token profile also accepts the registered media
        // type spelling. The machine door requires K6's explicit typ.
        if jsonwebtoken::decode_header(token).ok()?.typ.as_deref()? != "at+jwt" {
            return None;
        }
        let verified = self
            .verifier
            .verify_with_peer_policy(token, self.peer)
            .await
            .ok()?;
        registry_platform_oidc::refuse_delegated_token(&verified).ok()?;
        let claims = &verified.claims;
        let expected = config.machine_audience()?;
        let audience_matches = match claims.aud.as_ref()? {
            Audience::One(audience) => audience == expected,
            Audience::Many(audiences) => {
                matches!(audiences.as_slice(), [audience] if audience == expected)
            }
        };
        let client = verified.matched_client_id().ok()??;
        let raw = jwt_claims(token)?;
        if !audience_matches
            || raw.get("azp").is_some_and(serde_json::Value::is_null)
            || raw.get("client_id").is_some_and(serde_json::Value::is_null)
            || claims
                .azp
                .as_ref()
                .zip(claims.client_id.as_ref())
                .is_some_and(|(azp, id)| azp != id)
            || claims
                .extra
                .get("registry_actor_kind")
                .and_then(serde_json::Value::as_str)
                != Some("service")
            || config
                .sign_ins
                .iter()
                .any(|kind| kind.client_id.as_str() == client)
            || claims
                .extra
                .keys()
                .any(|key| key.starts_with("registry_grant_"))
        {
            return None;
        }
        Some(VerifiedMachine {
            client: client.to_owned(),
            scopes: verified.scopes,
        })
    }
}

struct VerifiedMachine {
    client: String,
    scopes: Vec<String>,
}

impl VerifiedMachine {
    fn caller<'a>(
        &self,
        config: &RuntimeConfig,
        function: &'a FunctionConfig,
    ) -> Option<Caller<'a>> {
        let required_scope = format!("function:{}", function.id.as_str());
        if !self.scopes.contains(&required_scope) {
            return None;
        }
        let client = self.client.as_str();
        if let Some(entry) = function
            .callers
            .machine
            .iter()
            .find(|entry| entry.client_id.as_str() == client)
        {
            let default = config.is_default_machine_client(client);
            let named = function
                .callers
                .machine
                .iter()
                .any(|caller| caller.role.is_some());
            let admitted = if named {
                !default && entry.role.is_some()
            } else {
                default
            };
            if !admitted {
                return None;
            }
            return Some(Caller {
                client: entry.client_id.as_str(),
                role: entry.role.as_ref().map(|role| role.as_str()),
                via: "machine",
            });
        }
        function
            .callers
            .coordinator
            .iter()
            .find(|entry| entry.client_id.as_str() == client)
            .map(|entry| Caller {
                client: entry.client_id.as_str(),
                role: None,
                via: "coordinator",
            })
    }
}

struct Caller<'a> {
    client: &'a str,
    role: Option<&'a str>,
    via: &'static str,
}

pub(super) enum MachineHeaders {
    Caller,
    Coordinator(RunHeaders),
}

pub(super) struct RunHeaders {
    correlation: RunCorrelation,
    milliseconds: u64,
}

impl RunHeaders {
    fn read(headers: &HeaderMap) -> Option<Self> {
        let value = |name| single_header(headers, name).ok().flatten();
        let identifier = |name| {
            value(name).filter(|text| {
                (1..=128).contains(&text.len())
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
        };
        let number =
            |name| value(name).filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()));
        let id = identifier(RUN_HEADERS[0])?.to_owned();
        let step = identifier(RUN_HEADERS[1])?.to_owned();
        let attempt = number(RUN_HEADERS[2])?
            .parse::<u32>()
            .ok()
            .filter(|value| *value > 0)?;
        let milliseconds = number(RUN_HEADERS[3])?.parse::<u64>().ok()?;
        Some(Self {
            correlation: RunCorrelation { id, step, attempt },
            milliseconds,
        })
    }
}

impl MachineHeaders {
    pub(super) fn attach(&self, headers: &mut HeaderMap) {
        if let Self::Coordinator(run) = self {
            for (name, value) in CALL_RUN_HEADERS.into_iter().zip([
                run.correlation.id.as_str(),
                run.correlation.step.as_str(),
                &run.correlation.attempt.to_string(),
            ]) {
                headers.insert(name, header_value(value));
            }
        }
    }
}

impl<G: Grants> Checker<G> {
    async fn machine_admission(
        &self,
        function: &FunctionConfig,
        caller: Caller<'_>,
        machine: Option<MachineHeaders>,
        started: std::time::Instant,
    ) -> Decision {
        let destination = &self.inner;
        let Some(journal) = &destination.journal else {
            tracing::error!("machine admission has no audit journal");
            return Decision::Unavailable;
        };
        let (Ok(call_id), Ok(span), Ok(client)) = (
            random_call_id(),
            random_hex(8),
            journal.client(caller.client),
        ) else {
            tracing::error!("machine admission could not derive its audit identifiers");
            return Decision::Unavailable;
        };
        let holder = PassHolder::Service {
            client,
            role: caller.role.map(str::to_owned),
            run: match &machine {
                Some(MachineHeaders::Coordinator(run)) => Some(run.correlation.clone()),
                _ => None,
            },
        };
        let Some(declaration) = destination.config.declaration_digest() else {
            return Decision::Unavailable;
        };
        let mut facts =
            CallFacts::machine_admission(function.id.as_str(), &call_id, caller.via, declaration);
        let Some(machine) = machine else {
            return machine_run_refusal(
                journal,
                &holder,
                facts,
                call_id,
                ProblemKind::CoordinatorRunHeaders,
            )
            .await;
        };
        let mut lifetime = Duration::from_secs(u64::from(function.timeout_seconds.get()));
        if let MachineHeaders::Coordinator(run) = &machine {
            lifetime = lifetime.min(Duration::from_millis(run.milliseconds.saturating_sub(200)));
            facts = facts.run(&run.correlation);
        }
        let deadline = started + lifetime;
        let has_time = || {
            deadline
                .saturating_duration_since(destination.passes.now())
                .as_millis()
                > 0
        };
        if !has_time() {
            return machine_run_refusal(
                journal,
                &holder,
                facts,
                call_id,
                ProblemKind::CoordinatorTimeout,
            )
            .await;
        }
        let pass = destination.passes.reserve_machine(PassGrant {
            holder: holder.clone(),
            function: function.id.as_str().to_owned(),
            as_caller: vec![],
            as_service: crate::pass::PassService::declared(function),
            call_id: call_id.clone(),
            deadline,
        });
        let (pass, outcome, reason) = match pass {
            Ok(pass) => (
                Some(MintedPass {
                    table: &destination.passes,
                    pass: Some(pass),
                }),
                Outcome::Ok,
                None,
            ),
            Err(MintError::Busy) => (None, Outcome::Busy, Some("rate-limited")),
            Err(MintError::Random(_)) => {
                tracing::error!("the operating system random source failed");
                return Decision::Unavailable;
            }
        };
        if !has_time() {
            return machine_run_refusal(
                journal,
                &holder,
                facts,
                call_id,
                ProblemKind::CoordinatorTimeout,
            )
            .await;
        }
        if let Err(error) = journal
            .record_holder(Action::FunctionAdmit, &holder, facts, outcome, reason)
            .await
        {
            tracing::error!(%error, "machine admission could not be audited");
            return Decision::Unavailable;
        }
        let Some(pass) = pass else {
            return Decision::CallRefused {
                call_id,
                answer: Box::new(Decision::RateLimited { retry_after: 1 }),
            };
        };
        let caller = URL_SAFE_NO_PAD.encode(
            json!({
                "kind": "service",
                "via": caller.via,
                "role": caller.role,
                "clientId": caller.client
            })
            .to_string(),
        );
        let pass = pass.keep();
        let Some(remaining) = destination.passes.finish_admission(&pass) else {
            return Decision::CallRefused {
                call_id,
                answer: Box::new(Decision::CoordinatorTimeout),
            };
        };
        Decision::Call(Box::new(CallHeaders {
            pass,
            traceparent: format!("00-{call_id}-{span}-01"),
            call_id,
            caller,
            timeout_milliseconds: remaining,
            machine: Some(machine),
            public: false,
        }))
    }
}

async fn machine_run_refusal(
    journal: &crate::journal::Journal,
    holder: &PassHolder,
    facts: CallFacts,
    call_id: String,
    kind: ProblemKind,
) -> Decision {
    if let Err(error) = journal
        .record_holder(
            Action::FunctionAdmit,
            holder,
            facts,
            Outcome::Refused,
            Some(kind.suffix()),
        )
        .await
    {
        tracing::error!(%error, "machine refusal could not be audited");
        return Decision::Unavailable;
    }
    let answer = if kind == ProblemKind::CoordinatorTimeout {
        Decision::CoordinatorTimeout
    } else {
        Decision::CoordinatorRunHeaders
    };
    Decision::CallRefused {
        call_id,
        answer: Box::new(answer),
    }
}

#[derive(Clone)]
struct Door<G: Grants> {
    checker: Checker<G>,
    verifier: MachineVerifier,
}

impl<G: Grants> Door<G> {
    async fn decide(&self, method: &Method, path: &str, headers: &HeaderMap) -> Decision {
        let config = &self.checker.inner.config;
        let started = self.checker.inner.passes.now();
        let verify_deadline = Instant::now() + config.check_timeout();
        let Some(path) = path
            .strip_prefix(MACHINE_CHECK_PREFIX)
            .filter(|path| clean_path(path))
        else {
            return Decision::MachineRefused;
        };
        let Some(function_path) = path.strip_prefix(MACHINE_FUNCTIONS_PREFIX) else {
            return Decision::MachineRefused;
        };
        let token = single_header(headers, header::AUTHORIZATION.as_str())
            .ok()
            .flatten()
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|token| {
                !token.is_empty()
                    && token.len() <= 8192
                    && token
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() && byte != b',')
            });
        let Some(token) = token else {
            return Decision::MachineRefused;
        };
        // The gateway omits cookies. Refuse a direct call carrying one as well.
        if headers.contains_key(header::COOKIE) {
            return Decision::MachineRefused;
        }
        let Ok(Some(verified)) =
            timeout_at(verify_deadline, self.verifier.authenticate(config, token)).await
        else {
            return Decision::MachineRefused;
        };
        // A lookup is visible only after the bearer has authenticated a
        // machine identity. Function scope and membership still gate admission.
        let id = function_path.split('/').next().unwrap_or("");
        let Some(function) = config
            .function(id)
            .filter(|function| function.has_machine_caller())
        else {
            return Decision::NotFound;
        };
        let Some(caller) = verified.caller(config, function) else {
            return Decision::MachineRefused;
        };
        if !matches!(*method, Method::GET | Method::HEAD)
            && !single_header(headers, IDEMPOTENCY_KEY_HEADER)
                .is_ok_and(|key| key.is_some_and(|key| !key.trim().is_empty()))
        {
            return Decision::MissingMachineKey;
        }
        let machine = if caller.via == "coordinator" {
            RunHeaders::read(headers).map(MachineHeaders::Coordinator)
        } else {
            Some(MachineHeaders::Caller)
        };
        self.checker
            .machine_admission(function, caller, machine, started)
            .await
    }
}

async fn check<G: Grants + Clone>(State(door): State<Door<G>>, request: Request) -> Response {
    let (request, _) = request.into_parts();
    let decision = door
        .decide(&request.method, request.uri.path(), &request.headers)
        .await;
    tracing::info!(outcome = decision.outcome(), "machine check");
    decision.into_response()
}

pub(crate) fn machine_router<G: Grants + Clone>(
    checker: Checker<G>,
    verifier: MachineVerifier,
) -> Router {
    Router::new()
        .route("/healthz", get(healthy))
        .route("/readyz", get(readiness::<G>).with_state(checker.clone()))
        .fallback(check::<G>)
        .with_state(Door { checker, verifier })
}
