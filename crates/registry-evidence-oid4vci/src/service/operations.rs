//! Optional private Evidence owner channel. The portal and the requesting
//! service present different verified identities. Neither supplies a policy,
//! a selector, a result or an issuer endpoint.
use super::{admit, authorize_offer, offer_limiter_key, problem, value_response, DeliveryService};
use crate::{
    authorizer::{AuthorizedOffer, MintResourceServer, OfferAuthorizer},
    offer::{credential_offer, generate_secret, offered_request, RequestedSubject},
    storage::{
        postgres::{
            operations::{StoredReceipt, PREFIX},
            PostgresStore,
        },
        CatalogGeneration,
    },
    store::{PreparedRequest, StoreError},
};
use axum::{
    body::Bytes,
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use chrono::Utc;

use registry_evidence_client::{
    nonce::{presentation_nonce, RequestNonce},
    operations::{
        is_boolean_question, Command, Finding, Kind, Limits, Mode, Outcome, PrivateCredential,
        Receipt, Reply, Request, PATH,
    },
    ChannelKind, EvidenceClient, EvidenceRequestSpec, JwksDocument,
};
use registry_evidence_verifier::verifier::{
    revoked_key_ids_are_usable, trusted_keys_are_usable, ExpectedValueForm,
    HolderBoundPresentationPolicy,
};
use registry_platform_httpsec::TraceContext;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const INTERACTIONS_PATH: &str = "/v1/evidence-interactions";

/// Installed independently of the caller. The ordinary Evidence client and
/// portable verifier do all verification. Offers use authenticated discovery.
pub enum Capability {
    Check {
        client: Arc<EvidenceClient>,
        question: Box<EvidenceRequestSpec>,
    },
    Presentation {
        policy: Box<HolderBoundPresentationPolicy>,
        keys: JwksDocument,
    },
    Offer {
        configuration: String,
        subjects: Vec<RequestedSubject>,
    },
    Status(Box<PrivateCredential>),
}

impl Capability {
    #[must_use]
    pub fn kind(&self) -> Kind {
        match self {
            Self::Check { .. } => Kind::Check,
            Self::Presentation { .. } => Kind::Presentation,
            Self::Offer { .. } => Kind::Offer,
            Self::Status(_) => Kind::Status,
        }
    }

    fn accepts(&self, request: &Request) -> bool {
        match self {
            Self::Check {
                question: q,
                client,
            } => {
                q.requirement == request.requirement
                    && q.configuration_revision == request.revision
                    && q.purpose == request.purpose
                    && q.audience == request.audience
                    && q.provided_by == request.issuer
                    && is_boolean_question(q)
                    && client.prepare(q.as_ref().clone()).is_ok()
            }
            Self::Presentation { policy: p, keys } => {
                p.requirement == request.requirement
                    && p.configuration_revision == request.revision
                    && p.issuance_purpose == request.purpose
                    && p.key_binding_audience == request.audience
                    && p.provided_by == request.issuer
                    && p.expected_subjects.len() == 1
                    && p.accepted_channels == [ChannelKind::Source]
                    && matches!(&p.expected_outputs[..],[one] if one.required && one.form==ExpectedValueForm::Boolean)
                    && trusted_keys_are_usable(keys).is_ok()
                    && revoked_key_ids_are_usable(&p.revoked_key_ids).is_ok()
            }
            Self::Offer {
                configuration,
                subjects,
            } => *configuration == request.requirement && subjects.len() == 1,
            Self::Status(credential) => credential.matches(request),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the private operation grant, catalog generation or caller profile is unusable")]
pub struct InvalidGrant;

/// An exact, expiring authorization posted by the owner at installation.
/// No grant is inferred from a request, a participant or an offer token.
pub struct Grant {
    context: Request,
    caller: AuthorizedOffer,
    portal: Option<AuthorizedOffer>,
    capability: Capability,
    valid_until: i64,
    limits: Limits,
}

fn authenticated(actor: &AuthorizedOffer) -> bool {
    [&actor.client, &actor.subject].into_iter().all(|field| {
        field.as_ref().is_some_and(|s| {
            !s.trim().is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
        })
    })
}

impl Grant {
    /// The template key is discarded. Every other member is mandatory and
    /// matched exactly for each new request and each recovery.
    pub fn new(
        template: &Request,
        caller: AuthorizedOffer,
        portal: Option<AuthorizedOffer>,
        capability: Capability,
        valid_until: i64,
        freshness_seconds: u32,
        maximum_age_seconds: u32,
    ) -> Result<Self, InvalidGrant> {
        let limits = Limits {
            freshness_seconds,
            maximum_age_seconds,
        };
        let wallet = matches!(template.kind, Kind::Offer | Kind::Presentation);
        if !template.valid()
            || !authenticated(&caller)
            || wallet != portal.is_some()
            || portal
                .as_ref()
                .is_some_and(|p| !authenticated(p) || p.client == caller.client)
            || !limits.valid()
            || valid_until <= 0
            || capability.kind() != template.kind
            || !capability.accepts(template)
        {
            return Err(InvalidGrant);
        }
        let mut context = template.clone();
        context.key.clear();
        Ok(Self {
            context,
            caller,
            portal,
            capability,
            valid_until,
            limits,
        })
    }

    fn tag(
        &self,
        store: &PostgresStore,
        generation: &CatalogGeneration,
    ) -> Result<String, InvalidGrant> {
        let identity = serde_json::to_string(&(
            &self.context,
            &self.caller.client,
            &self.caller.subject,
            self.portal.as_ref().map(|p| (&p.client, &p.subject)),
            generation.as_str(),
            self.limits.freshness_seconds,
            self.limits.maximum_age_seconds,
        ))
        .map_err(|_may_quote_private_scope| InvalidGrant)?;
        Ok(store.operation_tag("evidence.operation.scope", &identity))
    }
}

pub(super) struct Operations {
    store: Arc<PostgresStore>,
    authorizer: MintResourceServer,
    generation: String,
    grants: Vec<(String, Grant)>,
}

fn generation_pin(generation: &CatalogGeneration) -> Result<String, InvalidGrant> {
    let bytes = registry_platform_crypto::canonicalize_json(&json!(generation.as_str())).map_err(
        |cause| {
            // Report the failed step without logging the label or serializer input.
            let fault = match cause {
                registry_platform_crypto::JcsError::Json(_) => "JSON serialization",
                _ => "JSON canonicalization",
            };
            tracing::error!(
                fault,
                "could not fingerprint the private operation generation"
            );
            InvalidGrant
        },
    )?;
    Ok(registry_platform_config::sha256_uri(&bytes))
}

impl DeliveryService {
    /// Opt in only on a private installation with an independently authorized
    /// operation resource. No v1 or v2 configuration enables these routes.
    /// The operator migrates the owner store first. The pinned generation
    /// must change with any selector, trust, question, participant, grant
    /// or storage binding.
    pub fn with_operations(
        self,
        store: Arc<PostgresStore>,
        generation: CatalogGeneration,
        authorizer: MintResourceServer,
        grants: Vec<Grant>,
    ) -> Result<Self, InvalidGrant> {
        if grants.is_empty()
            || generation == CatalogGeneration::default()
            || generation
                .for_profile(crate::draft13::GENERATION_LABEL)
                .is_err()
            || authorizer.declared_scope().is_none()
        {
            return Err(InvalidGrant);
        }
        let mut installed: Vec<(String, Grant)> = Vec::new();
        for grant in grants {
            if grant.valid_until <= self.now()
                || installed.iter().any(|(_, other)| {
                    other.caller == grant.caller && other.context == grant.context
                })
            {
                return Err(InvalidGrant);
            }
            installed.push((grant.tag(&store, &generation)?, grant));
        }
        let mut service = self.with_store(store.clone(), generation);
        service.operations = Some(Operations {
            store,
            authorizer: authorizer.with_posture(service.config.posture.posture()),
            generation: generation_pin(&service.generation)?,
            grants: installed,
        });
        Ok(service)
    }
}

pub(super) fn routes(routes: Router<Arc<DeliveryService>>) -> Router<Arc<DeliveryService>> {
    routes
        .route(PATH, post(command))
        .route(INTERACTIONS_PATH, post(interaction))
}

enum Fault {
    Invalid,
    Denied,
    Conflict,
    Unavailable,
}
impl From<StoreError> for Fault {
    fn from(_: StoreError) -> Self {
        Self::Unavailable
    }
}
impl From<tokio_postgres::Error> for Fault {
    fn from(_: tokio_postgres::Error) -> Self {
        Self::Unavailable
    }
}
impl Fault {
    fn response(self) -> Response {
        let status = match self {
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Denied => {
                return super::refusal(
                    StatusCode::FORBIDDEN,
                    "access_denied",
                    "the private operation was refused",
                    super::FailedCheck::ActionGuard,
                )
            }
            Self::Conflict => StatusCode::CONFLICT,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        };
        problem(
            status,
            "invalid_request",
            "the private operation could not be completed",
        )
    }
}

async fn admit_private(
    service: &DeliveryService,
    headers: &HeaderMap,
) -> Result<AuthorizedOffer, Response> {
    let Some(ops) = &service.operations else {
        return Err(Fault::Denied.response());
    };
    let actor = authorize_offer(&ops.authorizer, headers).await?;
    if !authenticated(&actor) {
        return Err(Fault::Denied.response());
    }
    admit(&service.limits.offers, &offer_limiter_key(&actor)).await?;
    let mut media = headers.get_all(CONTENT_TYPE).iter();
    if media.next().is_none_or(|v| v != "application/json") || media.next().is_some() {
        return Err(Fault::Invalid.response());
    }
    Ok(actor)
}

async fn command(
    State(service): State<Arc<DeliveryService>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let trace = TraceContext::from_headers(&headers);
    let mut response = match admit_private(&service, &headers).await {
        Ok(actor) => match execute(&service, &actor, &body, &trace).await {
            Ok(reply) => value_response(StatusCode::OK, &json!(reply)),
            Err(fault) => fault.response(),
        },
        Err(refusal) => refusal,
    };
    trace.apply(response.headers_mut());
    response
}

fn checked_command(bytes: &[u8], generation: &str) -> Result<Command, Fault> {
    let command: Command =
        serde_json::from_slice(bytes).map_err(|_may_quote_private_command| Fault::Invalid)?;
    if command.expected_generation != generation {
        return Err(Fault::Denied);
    }
    if !command.request.valid() || RequestNonce::parse(&command.nonce).is_err() {
        return Err(Fault::Invalid);
    }
    Ok(command)
}

async fn execute(
    service: &DeliveryService,
    actor: &AuthorizedOffer,
    bytes: &[u8],
    trace: &TraceContext,
) -> Result<Reply, Fault> {
    let ops = service.operations.as_ref().ok_or(Fault::Denied)?;
    let Command {
        request,
        mode,
        nonce,
        ..
    } = checked_command(bytes, &ops.generation)?;
    let (scope, grant) = ops
        .grants
        .iter()
        .find(|(_, g)| {
            g.caller == *actor && g.context.same_scope(&request) && service.now() < g.valid_until
        })
        .ok_or(Fault::Denied)?;
    let store = &ops.store;
    let key = store.operation_tag("evidence.operation.key", &request.key);
    let mut db = store.client().await?;
    let tx = store.begin(&mut db, "begin owner operation").await?;
    let receipt = if let Some(record) = store.operation_by_key(&tx, &key, service.now()).await? {
        if record.scope != *scope {
            return Err(Fault::Conflict);
        }
        Some(record.receipt)
    } else if mode == Mode::Observe {
        None
    } else {
        let now = service.now();
        if now >= grant.valid_until {
            return Err(Fault::Denied);
        }
        let handle = generate_secret().to_string();
        let expires_at = store.deadline(now).min(grant.valid_until);
        let mut instruction = None;
        let mut offer_audit = None;
        let mut finding = Finding {
            outcome: Outcome::Prevented,
            verified_at: None,
            usable_until: None,
        };
        if mode == Mode::Create {
            match &grant.capability {
                Capability::Check { client, question } => {
                    finding = client
                        .with_trace_context(Some(trace))
                        .check_boolean(question, grant.limits)
                        .await
                        .map_err(|_question_not_authorized| Fault::Denied)?;
                }
                Capability::Status(credential) => {
                    finding = credential
                        .observe(Utc::now(), grant.limits)
                        .map_err(|_unusable_credential| Fault::Denied)?;
                }
                Capability::Presentation { .. } => {
                    store.reserve_presentation(&tx, now).await?;
                    let challenge = Zeroizing::new(
                        presentation_nonce()
                            .map_err(|_nonce_generation_failed| Fault::Unavailable)?,
                    );
                    instruction =
                        Some(PreparedRequest::new(&handle, "presentation", &challenge, 1));
                    finding.outcome = Outcome::Pending;
                }
                Capability::Offer {
                    configuration,
                    subjects,
                } => {
                    let catalog = service
                        .issuer
                        .catalog_with_trace(Some(trace))
                        .await
                        .map_err(|_catalog_unavailable| Fault::Unavailable)?;
                    let config = catalog.get(configuration).ok_or(Fault::Denied)?;
                    if catalog.provided_by != request.issuer
                        || config.purpose != request.purpose
                        || config.configuration_revision != request.revision
                        || config.id != request.requirement
                    {
                        return Err(Fault::Denied);
                    }
                    let offered = offered_request(
                        config,
                        &catalog.issued_by,
                        &catalog.provided_by,
                        catalog.assurance_profile,
                        subjects.clone(),
                    )
                    .map_err(|_invalid_offer_inputs| Fault::Denied)?;
                    let body = Zeroizing::new(
                        serde_json::to_string(&offered)
                            .map_err(|_may_quote_offer| Fault::Invalid)?,
                    );
                    let exchange = format!("{PREFIX}{handle}");
                    let prepared = PreparedRequest::new(&exchange, configuration, &body, 1);
                    let audit = service
                        .audit
                        .begin_offer_creation(&exchange, actor, Some(&trace.trace_id))
                        .await
                        .map_err(|_audit_unavailable| Fault::Unavailable)?;
                    let code = generate_secret();
                    if let Err(reason) = store
                        .remember_in(&tx, &code, None, &service.generation, &prepared, now)
                        .await
                    {
                        audit
                            .refused()
                            .await
                            .map_err(|_refusal_not_recorded| Fault::Unavailable)?;
                        return Err(reason.into());
                    }
                    offer_audit = Some(audit);
                    instruction = Some(PreparedRequest::new(&handle, configuration, &code, 1));
                    finding.outcome = Outcome::Offered;
                }
            }
        }
        let receipt = StoredReceipt {
            handle,
            outcome: finding.outcome,
            verified_at: finding.verified_at,
            usable_until: finding.usable_until.map(|time| time.min(grant.valid_until)),
        };
        let inserted = store
            .insert_operation(
                &tx,
                &key,
                scope,
                request.kind,
                &receipt,
                expires_at,
                &service.generation,
                instruction.as_ref(),
            )
            .await;
        if let Some(audit) = offer_audit {
            if inserted.is_err() || service.now() >= expires_at {
                audit
                    .refused()
                    .await
                    .map_err(|_refusal_not_recorded| Fault::Unavailable)?;
                return Err(Fault::Unavailable);
            }
            // No code may be disclosed without an acknowledged audit write.
            audit
                .created()
                .await
                .map_err(|_creation_not_recorded| Fault::Unavailable)?;
        }
        inserted?;
        Some(receipt)
    };
    if service.now() >= grant.valid_until {
        return Err(Fault::Denied);
    }
    tx.commit().await?;
    // Both new and recovered rows have the exact scope computed by Grant::tag
    // for this catalogue. A lookup miss also names this owner's generation.
    Ok(Reply {
        nonce,
        generation: ops.generation.clone(),
        receipt: receipt.map(|r| Receipt {
            generation: ops.generation.clone(),
            handle: r.handle,
            outcome: r.outcome,
            verified_at: r.verified_at,
            usable_until: r.usable_until,
        }),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Interaction {
    handle: String,
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum Action {
    Resume {},
    Present { presentation: String },
    Decline {},
    Abandon {},
}

async fn interaction(
    State(service): State<Arc<DeliveryService>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match admit_private(&service, &headers).await {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    match interact(&service, &actor, &body).await {
        Ok(answer) => value_response(StatusCode::OK, &answer),
        Err(fault) => fault.response(),
    }
}

async fn interact(
    service: &DeliveryService,
    actor: &AuthorizedOffer,
    bytes: &[u8],
) -> Result<Value, Fault> {
    let Interaction { handle, action } =
        serde_json::from_slice(bytes).map_err(|_may_quote_wallet_reply| Fault::Invalid)?;
    RequestNonce::parse(&handle).map_err(|_invalid_handle| Fault::Invalid)?;
    let ops = service.operations.as_ref().ok_or(Fault::Denied)?;
    let store = &ops.store;
    let mut db = store.client().await?;
    let tx = store.begin(&mut db, "begin owner interaction").await?;
    let mut record = store
        .operation_by_handle(&tx, &handle, service.now())
        .await?
        .ok_or(Fault::Denied)?;
    let (_, grant) = ops
        .grants
        .iter()
        .find(|(scope, g)| {
            *scope == record.scope
                && g.portal.as_ref() == Some(actor)
                && service.now() < g.valid_until
        })
        .ok_or(Fault::Denied)?;
    if !matches!(record.receipt.outcome, Outcome::Pending | Outcome::Offered) {
        tx.commit().await?;
        return Err(Fault::Conflict);
    }
    let instruction = || {
        store
            .instruction(&record, &service.generation)
            .map_err(|error| {
                if matches!(error, StoreError::Unknown) {
                    Fault::Conflict
                } else {
                    Fault::Unavailable
                }
            })
    };
    let answer = match action {
        Action::Resume {} => {
            let instruction = instruction()?;
            match &grant.capability {
                Capability::Presentation { .. } => {
                    json!({"nonce":instruction.body(),"audience":grant.context.audience,"expiresAt":record.expires_at})
                }
                Capability::Offer { .. } => {
                    let offer = credential_offer(
                        &service.config.credential_issuer,
                        instruction.kind(),
                        instruction.body(),
                        false,
                    );
                    json!({"credentialOffer":offer,"expiresAt":record.expires_at})
                }
                _ => return Err(Fault::Denied),
            }
        }
        action => {
            let (outcome, times) = match action {
                Action::Decline {} => (Outcome::Declined, None),
                Action::Abandon {} => (Outcome::Abandoned, None),
                Action::Present { presentation } => {
                    let presentation = Zeroizing::new(presentation);
                    let Capability::Presentation { policy, keys } = &grant.capability else {
                        return Err(Fault::Conflict);
                    };
                    match grant.limits.presentation(
                        policy,
                        keys,
                        instruction()?.body(),
                        presentation.as_bytes(),
                        Utc::now(),
                    ) {
                        Ok(finding) => (
                            finding.outcome,
                            finding
                                .verified_at
                                .zip(finding.usable_until.map(|t| t.min(grant.valid_until))),
                        ),
                        Err(_presentation_not_verified) => (Outcome::NotEstablished, None),
                    }
                }
                Action::Resume {} => return Err(Fault::Invalid),
            };
            store
                .complete_operation(&tx, &mut record.receipt, outcome, times)
                .await?;
            json!({"accepted":true})
        }
    };
    if service.now() >= record.expires_at.min(grant.valid_until) {
        return Err(Fault::Conflict);
    }
    tx.commit().await?;
    Ok(answer)
}

impl Operations {
    /// A spent token cannot start a second request. Before reaching the
    /// issuer, require the original, still live grant on this installation.
    pub(super) async fn admits_claim(&self, handle: &str, now: i64) -> Result<bool, StoreError> {
        let mut db = self.store.client().await?;
        let tx = self.store.begin(&mut db, "admit claimed operation").await?;
        let record = self
            .store
            .operation_by_handle(&tx, handle, now)
            .await?
            .ok_or(StoreError::Unknown)?;
        tx.commit()
            .await
            .map_err(|_commit_not_confirmed| StoreError::Unavailable)?;
        Ok(record.receipt.outcome == Outcome::Received
            && record.expires_at > now
            && self.grants.iter().any(|(scope, g)| {
                *scope == record.scope && g.valid_until > now && g.context.kind == Kind::Offer
            }))
    }

    pub(super) async fn finish_claim(
        &self,
        handle: &str,
        outcome: Outcome,
    ) -> Result<(), StoreError> {
        let mut db = self.store.client().await?;
        let tx = self
            .store
            .begin(&mut db, "record issuer confirmation")
            .await?;
        let mut record = self
            .store
            .operation_by_handle(&tx, handle, 0)
            .await?
            .ok_or(StoreError::Unknown)?;
        if record.receipt.outcome != Outcome::Received {
            return Err(StoreError::Unknown);
        }
        self.store
            .complete_operation(&tx, &mut record.receipt, outcome, None)
            .await?;
        tx.commit()
            .await
            .map_err(|_commit_not_confirmed| StoreError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installed_catalogue_decides_every_private_command() {
        let current = generation_pin(&CatalogGeneration::new("test-v1").unwrap()).unwrap();
        let next = generation_pin(&CatalogGeneration::new("test-v2").unwrap()).unwrap();
        assert_eq!(
            current,
            "sha256:dae23e878b89723c0beb5d5903133eea8cfbe0545da54d47324002006a0c19c1"
        );
        let mut request: Request = serde_json::from_str(include_str!(
            "../../../../products/evidence/fixtures/private-operations/presentation.json"
        ))
        .unwrap();
        for kind in [Kind::Check, Kind::Presentation, Kind::Offer, Kind::Status] {
            request.kind = kind;
            request.credential_ref = (kind == Kind::Status).then(|| "asset-1".to_owned());
            for mode in [Mode::Create, Mode::Observe, Mode::Prevent] {
                let command = Command {
                    mode,
                    request: request.clone(),
                    nonce: RequestNonce::generate().unwrap().as_str().to_owned(),
                    expected_generation: current.clone(),
                };
                let bytes = serde_json::to_vec(&command).unwrap();
                assert!(checked_command(&bytes, &current).is_ok());
                assert!(matches!(checked_command(&bytes, &next), Err(Fault::Denied)));
            }
        }
    }
}
