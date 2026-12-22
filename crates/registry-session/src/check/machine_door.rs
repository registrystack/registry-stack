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
use registry_platform_authcommon::{record_refusal, FailedCheck, RefusalNote, RefusalRecorder};
use registry_platform_httputil::PeerPolicy;
use registry_platform_oidc::{Audience, JwksFetcher, TokenVerifier, TokenVerifierConfig};
use serde_json::json;
use tokio::time::{timeout_at, Instant};

use super::{
    clean_path, has_forbidden_call_context_header, header_value, healthy, random_call_id,
    random_hex, readiness, single_header, CallHeaders, Checker, Decision, MintedPass,
};
use crate::config::{FunctionConfig, RuntimeConfig, MACHINE_FUNCTIONS_PREFIX};
use crate::grants::Grants;
use crate::issuer::{jwt_claims, ID_TOKEN_ALGORITHMS};
use crate::journal::{Action, CallFacts, Outcome};
use crate::pass::{CallTimes, MintError, PassGrant, PassHolder, RunCorrelation};
use crate::wire::{ProblemKind, CALL_RUN_HEADERS, IDEMPOTENCY_KEY_HEADER, RUN_HEADERS};

pub(crate) const MACHINE_CHECK_PREFIX: &str = "/machine";

#[derive(Clone)]
pub(crate) struct MachineVerifier {
    verifier: TokenVerifier,
    peer: PeerPolicy,
    /// Bounds the refusal lines per check, because anyone can reach the door.
    refusals: Arc<RefusalRecorder>,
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
            refusals: Arc::new(
                RefusalRecorder::new("session").expect("the refusal checks are a closed set"),
            ),
        })
    }

    /// Verify the machine credential within `deadline`. The answer never says
    /// why a credential was refused, so the reason goes to the operator's log:
    /// the check and its fixed remedy, never the token or a claim value.
    async fn admit(
        &self,
        config: &RuntimeConfig,
        token: &str,
        deadline: Instant,
    ) -> Option<VerifiedMachine> {
        // Verification waits only on the issuer's key set.
        let note = match timeout_at(deadline, self.authenticate(config, token)).await {
            Ok(Ok(verified)) => return Some(verified),
            Ok(Err(note)) => note,
            Err(_) => RefusalNote::new(FailedCheck::KeySourceUnavailable),
        };
        self.log_refusal(note);
        None
    }

    fn log_refusal(&self, note: RefusalNote) {
        record_refusal!(self.refusals, note);
    }

    async fn authenticate(
        &self,
        config: &RuntimeConfig,
        token: &str,
    ) -> Result<VerifiedMachine, RefusalNote> {
        let refused = RefusalNote::new;
        // The shared access-token profile also accepts the registered media
        // type spelling. The machine door requires K6's explicit typ.
        let header = jsonwebtoken::decode_header(token)
            .map_err(|_| refused(FailedCheck::CredentialMalformed))?;
        if header.typ.as_deref() != Some("at+jwt") {
            return Err(refused(FailedCheck::TokenType));
        }
        let verified = self
            .verifier
            .verify_with_peer_policy(token, self.peer)
            .await
            .map_err(|error| {
                let note = refused(error.failed_check());
                match error.remedy(false) {
                    Some(remedy) => note.with_remedy(remedy),
                    None => note,
                }
            })?;
        let claims = &verified.claims;
        let expected = config.machine_audience();
        let audience_matches = match claims.aud.as_ref() {
            Some(Audience::One(audience)) => Some(audience.as_str()) == expected,
            Some(Audience::Many(audiences)) => {
                matches!(audiences.as_slice(), [audience] if Some(audience.as_str()) == expected)
            }
            None => false,
        };
        if !audience_matches {
            return Err(refused(FailedCheck::TokenAudience));
        }
        let Ok(Some(client)) = verified.matched_client_id() else {
            return Err(refused(FailedCheck::TokenClient));
        };
        let raw = jwt_claims(token).ok_or(refused(FailedCheck::CredentialMalformed))?;
        if raw.get("azp").is_some_and(serde_json::Value::is_null)
            || raw.get("client_id").is_some_and(serde_json::Value::is_null)
            || claims
                .azp
                .as_ref()
                .zip(claims.client_id.as_ref())
                .is_some_and(|(azp, id)| azp != id)
        {
            return Err(refused(FailedCheck::TokenClaims));
        }
        if claims
            .extra
            .get("registry_actor_kind")
            .and_then(serde_json::Value::as_str)
            != Some("service")
        {
            return Err(refused(FailedCheck::ActorKind));
        }
        if config
            .sign_ins
            .iter()
            .any(|kind| kind.client_id.as_str() == client)
        {
            return Err(refused(FailedCheck::TokenClient));
        }
        if claims
            .extra
            .keys()
            .any(|key| key.starts_with("registry_grant_"))
        {
            return Err(refused(FailedCheck::TaskGrantClaims));
        }
        Ok(VerifiedMachine {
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
    /// The caller `function` admits this machine as, or the check it failed.
    fn caller<'a>(
        &self,
        config: &RuntimeConfig,
        function: &'a FunctionConfig,
    ) -> Result<Caller<'a>, FailedCheck> {
        let required_scope = format!("function:{}", function.id.as_str());
        if !self.scopes.contains(&required_scope) {
            return Err(FailedCheck::Scope);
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
                return Err(FailedCheck::RequesterClient);
            }
            return Ok(Caller {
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
            .ok_or(FailedCheck::RequesterClient)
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
            // Keyed audit pseudonym for the journal only; verified client
            // identity is carried separately in `client_id`.
            client,
            client_id: caller.client.to_owned(),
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
        let mut times = CallTimes::of(function, started);
        if let MachineHeaders::Coordinator(run) = &machine {
            times =
                times.capped(started + Duration::from_millis(run.milliseconds.saturating_sub(200)));
            facts = facts.run(&run.correlation);
        }
        let has_time = || {
            times
                .first_byte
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
            deadline: times.deadline,
            bound: times.bound,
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
        let Some(remaining) = destination.passes.finish_admission(&pass, times.first_byte) else {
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
            webhook: None,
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
        if has_forbidden_call_context_header(headers) {
            return Decision::MachineRefused;
        }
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
        let Some(verified) = self.verifier.admit(config, token, verify_deadline).await else {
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
        let caller = match verified.caller(config, function) {
            Ok(caller) => caller,
            Err(check) => {
                self.verifier.log_refusal(RefusalNote::new(check));
                return Decision::MachineRefused;
            }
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

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::Duration;

    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use registry_platform_audit::AuditWriter;
    use registry_platform_oidc::call_context::CallContextCallerKind;

    use super::*;
    use crate::check::tests::AuditLines;
    use crate::clock::ManualClock;
    use crate::grants::fake::FakeIssuer;
    use crate::journal::tests::{assert_keyed_service_journal, keyed_journal};
    use crate::store::Store;

    #[tokio::test]
    async fn machine_and_coordinator_admissions_store_verified_client_id_distinct_from_journal_pseudonym(
    ) {
        let lines = AuditLines::default();
        let config = Arc::new(
            crate::config::tests::load(include_str!("../../tests/gateway/runtime-machine.yaml"))
                .expect("machine runtime fixture"),
        );
        let clock = Arc::new(ManualClock::new());
        let writer = AuditWriter::from_line_sink_without_posture(Box::new(lines.clone()));
        let clients = config
            .sign_ins
            .iter()
            .map(|k| (k.id.as_str(), k.client_id.as_str()));
        let journal = Arc::new(keyed_journal(writer, &config.issuer.id, clients, 0x42));
        let checker = Checker::new(
            config.clone(),
            Arc::new(Store::new(clock.clone(), 16, 16)),
            FakeIssuer::new(clock),
        )
        .with_journal(journal.clone());

        let expected_run = RunCorrelation {
            id: "00000000-0000-4000-8000-000000000001".to_owned(),
            step: "review".to_owned(),
            attempt: 2,
        };
        let run_headers: HeaderMap = [
            expected_run.id.as_str(),
            expected_run.step.as_str(),
            "2",
            "5000",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, v)| {
            (
                HeaderName::from_static(RUN_HEADERS[i]),
                HeaderValue::from_str(v).expect("header"),
            )
        })
        .collect();

        let cases = [
            (
                "machine-named",
                "renew",
                "scheduler-client",
                Some("scheduler"),
                None,
            ),
            (
                "machine-default",
                "preview",
                "permits-functions-caller",
                None,
                None,
            ),
            (
                "coordinator",
                "renew",
                "coordinator-client",
                None,
                Some(expected_run),
            ),
        ];

        let mut admitted = Vec::with_capacity(cases.len());
        let mut seen = HashSet::new();
        for (label, function_id, raw_client, expected_role, expected_run) in &cases {
            let expected_via = if expected_run.is_some() {
                "coordinator"
            } else {
                "machine"
            };
            let function = config.function(function_id).expect("configured function");
            let caller = VerifiedMachine {
                client: (*raw_client).to_owned(),
                scopes: vec![format!("function:{function_id}")],
            }
            .caller(&config, function)
            .expect("admitted caller");
            assert_eq!(caller.via, expected_via, "{label}: caller via");
            let headers = expected_run.as_ref().map_or(MachineHeaders::Caller, |_| {
                MachineHeaders::Coordinator(RunHeaders::read(&run_headers).expect("run headers"))
            });
            let Decision::Call(call) = checker
                .machine_admission(function, caller, Some(headers), checker.passes().now())
                .await
            else {
                panic!("{label}: expected admitted call decision");
            };

            let grant = checker
                .passes()
                .find(call.pass.expose())
                .expect("minted pass");
            assert_eq!(
                grant.holder.caller_kind(),
                Some(CallContextCallerKind::Service),
                "{label}"
            );
            let pseudonym = journal.client(raw_client).expect("keyed pseudonym");
            assert!(
                pseudonym.starts_with("hmac-sha256:") && seen.insert(pseudonym.clone()),
                "{label}: expected distinct keyed pseudonym"
            );
            let PassHolder::Service {
                client,
                client_id,
                role,
                run,
            } = &grant.holder
            else {
                panic!("{label}: expected PassHolder::Service");
            };
            assert!(
                client_id == *raw_client && client == &pseudonym && client != client_id,
                "{label}: verified client_id and keyed journal pseudonym mismatch"
            );
            assert!(
                role.as_deref() == *expected_role && *run == *expected_run,
                "{label}: role or run correlation mismatch"
            );
            admitted.push((*label, call.call_id, pseudonym, expected_via));
        }

        checker.live_calls().end_all(Duration::from_secs(5)).await;
        let raw_clients: Vec<(&str, &str)> = cases.iter().map(|c| (c.0, c.2)).collect();
        assert_keyed_service_journal(
            &lines.text(),
            &raw_clients,
            &admitted,
            &["function-admit", "function-end"],
        );
    }
}
