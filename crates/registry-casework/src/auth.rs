use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use registry_casework_core::{
    AccessProfile, ActorContext, CaseworkActsAs, CaseworkProject, IssuerPrincipal,
};
use registry_platform_authcommon::{validate_compact_access_token, DeclaredScope, FailedCheck};
use registry_platform_httputil::PeerPolicy;
use registry_platform_oidc::call_context::{
    CallContextVerificationError, CallContextVerifier, VerifiedCallContext, TXN_TOKEN_HEADER,
};
use registry_platform_oidc::{
    caller_kind, refuse_identity_only, refuses_development_assertion, ActorKind, Audience,
    CallerKind, CallerKindError, ClaimNames, DeclaredKinds, IssuerEntry, IssuerSet, IssuerSetError,
    JwksFetcher, OidcError, TokenVerifier, TokenVerifierConfig, VerifiedCaller, VerifiedToken,
};
use serde_json::Value;
use thiserror::Error;

use crate::CaseworkIssuerVerifier;

pub(crate) mod delegated;

pub struct CaseworkAuthenticator {
    /// The issuers a token may come from. A token is verified only by the
    /// entry whose issuer it names.
    issuers: IssuerSet,
    /// What each entry configures beyond its verifier, by issuer id.
    entries: BTreeMap<Arc<str>, IssuerFacts>,
    /// Session's verifier binds to the primary bearer and its verifying entry.
    call_context: Option<CallContextVerifier>,
    /// The verifier of a human source token, by context provider and then by
    /// the issuer id of the entry that verified the Casework token.
    source_verifiers: BTreeMap<String, BTreeMap<Arc<str>, TokenVerifier>>,
    profiles: BTreeMap<String, AccessProfile>,
    /// Requester profiles through which a person reads their own review
    /// requests; they authenticate a person as strictly as reviewer profiles.
    initiator_profiles: BTreeSet<String>,
    /// Static `(profile, issuer, subject)` triples from `project.trusted_producers`,
    /// used to narrow implicit Requester profile fit on producer routes without
    /// reading target state or widening eligibility.
    trusted_producers: Vec<TrustedProducerIdentity>,
    delegated_staff_readers: BTreeMap<String, crate::DelegatedStaffReaderConfig>,
}

struct TrustedProducerIdentity {
    profile: String,
    issuer: String,
    subject: String,
}

/// Static route-fit constraint for `CaseworkActsAs::Requester` profiles during
/// implicit profile selection (when `accessProfile` is omitted). Explicit
/// `accessProfile` selectors ignore this and let the handler enforce its usual
/// role/producer refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequesterFit {
    /// Any Requester profile can serve the route (e.g. `GET /v1/casework`).
    Any,
    /// Only a Requester profile matching a configured `trustedProducers`
    /// `(profile, issuer, subject)` identity can serve the route.
    TrustedProducer,
    /// A configured `trustedProducers` identity or a declared `initiatorProfile`
    /// can serve the route (e.g. `GET /v1/review-requests/{id}/history`).
    TrustedProducerOrInitiator,
}

/// One issuer entry's settings that the authenticator reads after the set
/// verified a token.
pub(crate) struct IssuerFacts {
    /// The one audience every token from this entry carries.
    audience: String,
    /// The claim this entry's tokens carry scopes in. A scope refusal names
    /// it to the operator.
    scope_claim: String,
    /// The entry's verifier settings, whose key trust and lifetime policy a
    /// human source token from the same issuer reuses.
    source_config: TokenVerifierConfig,
    keys: Arc<JwksFetcher>,
    declared: DeclaredKinds,
    /// Access profiles this issuer entry may reach, or `None` for all.
    access_profiles: Option<BTreeSet<String>>,
}

impl IssuerFacts {
    fn reaches_profile(&self, profile_id: &str) -> bool {
        self.access_profiles
            .as_ref()
            .is_none_or(|allowed| allowed.contains(profile_id))
    }
}

tokio::task_local! {
    /// The operator-declared values of the scope check the current request
    /// failed. The HTTP edge scopes it around each request and attaches it to
    /// the refusal answer's extensions, which are never written to the wire.
    pub(crate) static DECLARED_SCOPE: std::cell::RefCell<Option<DeclaredScope>>;
    /// The sentence that names the setting involved when the issuer set
    /// refused the current request's token. The HTTP edge scopes it around
    /// each request and puts it on the refusal's log line, never in its body.
    pub(crate) static CALLER_REMEDY: Cell<Option<&'static str>>;
}

/// Record, for the operator's refusal line, the scope the operation needs
/// and the access profile that was applied. Both are declared by the
/// configuration or the package, never read from the token.
fn declare_scope_refusal(
    scope_claim: &str,
    required_scope: Option<&str>,
    access_profile: Option<&str>,
) {
    let mut declared = DeclaredScope::new(scope_claim);
    if let Some(scope) = required_scope {
        declared = declared.with_required_scope(scope);
    }
    if let Some(profile) = access_profile {
        declared = declared.with_access_profile(profile);
    }
    // Outside an HTTP request there is no line to carry it.
    let _ = DECLARED_SCOPE.try_with(|slot| *slot.borrow_mut() = Some(declared));
}

fn clear_declared_scope() {
    let _ = DECLARED_SCOPE.try_with(|slot| *slot.borrow_mut() = None);
}

/// Record, for the operator's refusal line, the setting the issuer set named
/// when it refused the token.
fn declare_caller_remedy(remedy: Option<&'static str>) {
    // Outside an HTTP request there is no line to carry it.
    let _ = CALLER_REMEDY.try_with(|slot| slot.set(remedy));
}

/// The operator hint when a token of a source pair does not resolve to the
/// human actor kind.
const SOURCE_PAIR_KIND_REMEDY: &str = "Both tokens of a source pair must resolve to the human actor kind under the issuer entry that verified the Casework token. Declare each token's client in that entry's clientActorKinds, or have the provider write registry_actor_kind.";

/// Whether the verified caller is a person: its kind, declared or claimed,
/// resolved to human.
fn is_person(kind: CallerKind) -> bool {
    kind.kind() == Some(ActorKind::Human)
}

impl CaseworkAuthenticator {
    /// Constructs an authenticator from a project already validated by
    /// [`CaseworkProject::load`] or [`CaseworkProject::check`] and one
    /// verifier per issuer entry. Two entries that name one issuer, or one
    /// issuer id, are refused.
    pub fn new(
        project: &CaseworkProject,
        verifiers: Vec<CaseworkIssuerVerifier>,
    ) -> Result<Self, IssuerSetError> {
        let mut entries = BTreeMap::new();
        let mut issuer_entries = Vec::new();
        for issuer in verifiers {
            let id: Arc<str> = Arc::from(issuer.id.as_str());
            let facts = IssuerFacts {
                audience: issuer
                    .verifier
                    .audiences
                    .first()
                    .cloned()
                    .unwrap_or_default(),
                scope_claim: issuer.verifier.scope_claim.clone(),
                source_config: issuer.verifier.clone(),
                keys: Arc::clone(&issuer.keys),
                declared: issuer.declared.clone(),
                access_profiles: issuer.access_profiles,
            };
            // A repeated id would let two entries answer to one name, which
            // is refused like two entries naming one issuer.
            if entries.insert(Arc::clone(&id), facts).is_some() {
                return Err(IssuerSetError::DuplicateIss {
                    first: issuer.id.clone(),
                    second: issuer.id,
                });
            }
            issuer_entries.push(IssuerEntry::new(
                id,
                TokenVerifier::new(issuer.verifier, issuer.keys),
                issuer.declared,
            ));
        }
        Ok(Self {
            issuers: IssuerSet::new(issuer_entries, ClaimNames::default())?
                .with_peer_policy(PeerPolicy::RefuseDevelopmentPeer),
            entries,
            call_context: None,
            source_verifiers: BTreeMap::new(),
            profiles: project
                .access_profiles
                .iter()
                .cloned()
                .map(|profile| (profile.id.clone(), profile))
                .collect(),
            initiator_profiles: project
                .trusted_producers
                .iter()
                .filter_map(|producer| producer.initiator_profile.clone())
                .collect(),
            trusted_producers: project
                .trusted_producers
                .iter()
                .map(|producer| TrustedProducerIdentity {
                    profile: producer.profile.clone(),
                    issuer: producer.issuer.clone(),
                    subject: producer.subject.clone(),
                })
                .collect(),
            delegated_staff_readers: BTreeMap::new(),
        })
    }

    #[must_use]
    pub(crate) fn with_call_context_verifier(
        mut self,
        verifier: Option<CallContextVerifier>,
    ) -> Self {
        self.call_context = verifier;
        self
    }

    #[must_use]
    pub fn with_peer_policy(mut self, peer_policy: PeerPolicy) -> Self {
        self.issuers = self.issuers.with_peer_policy(peer_policy);
        self
    }

    /// Source authentication shares existing issuer/key trust, never Casework
    /// client admission. BReg independently enforces source client authority.
    /// Each provider gets one verifier per issuer entry whose audience differs
    /// from the provider's, so a source token is verified under the issuer
    /// that verified the Casework token it pairs with.
    #[must_use]
    pub fn with_human_source_audiences(mut self, audiences: BTreeMap<String, String>) -> Self {
        for (provider, audience) in audiences {
            for (id, facts) in &self.entries {
                if audience == facts.audience {
                    continue;
                }
                // Reuse only cryptographic trust and lifetime policy. In
                // particular, Casework clients, assertion authorities and
                // scope mappings are not source admission policy. BReg owns
                // those independent decisions, so this verifier alone leaves
                // the assertion authority to it.
                let existing = &facts.source_config;
                let mut config = TokenVerifierConfig::access_token_profile(
                    existing.issuer.clone(),
                    vec![audience.clone()],
                    existing.allowed_algorithms.clone(),
                    existing.allowed_typ.clone(),
                );
                config.scope_claim = existing.scope_claim.clone();
                config.scope_separator = existing.scope_separator;
                config.denied_kids = existing.denied_kids.clone();
                config.max_token_lifetime = existing.max_token_lifetime;
                config.leeway = existing.leeway;
                self.source_verifiers
                    .entry(provider.clone())
                    .or_default()
                    .insert(
                        Arc::clone(id),
                        TokenVerifier::new(config, Arc::clone(&facts.keys))
                            .leaving_assertion_issuer_to_source(),
                    );
            }
        }
        self
    }

    #[cfg(test)]
    pub(crate) async fn corpus_actor_kind(&self, token: &str) -> Option<ActorKind> {
        self.verify_caller(token)
            .await
            .expect("admitted caller")
            .0
            .kind
            .kind()
    }

    /// Verify `token` with the entry whose issuer it names, settle the
    /// caller's kind, and refuse an identity-only token. A refusal keeps the
    /// setting it names for the operator's log line.
    pub(crate) async fn verify_caller(
        &self,
        token: &str,
    ) -> Result<(VerifiedCaller, &IssuerFacts), AuthenticationError> {
        self.verify_caller_with(token, None).await
    }

    /// [`Self::verify_caller`] for the delegated staff reader path, admitting
    /// a delegated token only when the policy exists and its bound client and
    /// actor match the verified token's `act` claim.
    pub(crate) async fn verify_delegated_caller(
        &self,
        token: &str,
        policy_id: &str,
    ) -> Result<(VerifiedCaller, &IssuerFacts), AuthenticationError> {
        let binding = self.delegated_staff_readers.get(policy_id);
        self.verify_caller_with(token, Some(binding)).await
    }

    pub(crate) fn verify_call_context(
        &self,
        headers: &axum::http::HeaderMap,
        token: &str,
        facts: &IssuerFacts,
    ) -> Result<Option<VerifiedCallContext>, CallContextVerificationError> {
        let Some(verifier) = &self.call_context else {
            return Ok(None);
        };
        // Runtime entries have one audience. A manually assembled verifier
        // with several cannot identify the binding by their order.
        match facts.source_config.audiences.as_slice() {
            [audience] => verifier.verify_optional_header(headers, audience, token),
            _ if !headers.contains_key(TXN_TOKEN_HEADER) => Ok(None),
            _ => Err(CallContextVerificationError::TargetAudienceMismatch),
        }
    }

    async fn verify_caller_with(
        &self,
        token: &str,
        delegation_binding: Option<Option<&crate::DelegatedStaffReaderConfig>>,
    ) -> Result<(VerifiedCaller, &IssuerFacts), AuthenticationError> {
        validate_compact_access_token(token)
            .map_err(|_| AuthenticationError::Refused(FailedCheck::CredentialMalformed))?;
        let verified = match delegation_binding {
            Some(binding) => {
                self.issuers
                    .verify_with_delegation(token, &|verified| {
                        binding.is_some_and(|binding| {
                            delegated::matches_bound_actor(verified, binding)
                        })
                    })
                    .await
            }
            None => self.issuers.verify(token).await,
        };
        let caller = verified.map_err(|refusal| {
            declare_caller_remedy(refusal.remedy);
            if matches!(
                refusal.error,
                registry_platform_oidc::OidcError::DevelopmentAssertion
            ) {
                AuthenticationError::DevelopmentAssertion
            } else {
                AuthenticationError::Refused(refusal.failed_check())
            }
        })?;
        // The set and this map hold the same ids, so an entry that verified
        // a token always has its settings here.
        let facts = self
            .entries
            .get(&caller.issuer_id)
            .ok_or(AuthenticationError::Refused(FailedCheck::TokenIssuer))?;
        Ok((caller, facts))
    }

    fn check_peer_posture(&self, token: &VerifiedToken) -> Result<(), AuthenticationError> {
        if self
            .issuers
            .peer_policy()
            .is_some_and(|peer_policy| refuses_development_assertion(token, peer_policy))
        {
            return Err(AuthenticationError::DevelopmentAssertion);
        }
        Ok(())
    }

    pub(crate) async fn verify_human_source_pair(
        &self,
        casework: &str,
        source: &str,
        provider: &str,
    ) -> Result<(), AuthenticationError> {
        validate_compact_access_token(source)
            .map_err(|_| AuthenticationError::Refused(FailedCheck::CredentialMalformed))?;
        let source_verifiers = self
            .source_verifiers
            .get(provider)
            .ok_or(AuthenticationError::Refused(FailedCheck::AccessProfile))?;
        let (primary, facts) = self.verify_caller(casework).await?;
        let source_verifier = source_verifiers
            .get(&primary.issuer_id)
            .ok_or(AuthenticationError::Refused(FailedCheck::AccessProfile))?;
        let secondary = match self.issuers.peer_policy() {
            Some(peer_policy) => source_verifier
                .verify_with_peer_policy(source, peer_policy)
                .await
                .map_err(|error| {
                    if matches!(
                        error,
                        registry_platform_oidc::OidcError::DevelopmentAssertion
                    ) {
                        AuthenticationError::DevelopmentAssertion
                    } else {
                        if matches!(
                            error,
                            OidcError::DelegationNotAccepted | OidcError::SenderConstrained
                        ) {
                            declare_caller_remedy(error.remedy(false));
                        }
                        AuthenticationError::Refused(error.failed_check())
                    }
                })?,
            None => source_verifier.verify(source).await.map_err(|error| {
                if matches!(
                    error,
                    OidcError::DelegationNotAccepted | OidcError::SenderConstrained
                ) {
                    declare_caller_remedy(error.remedy(false));
                }
                AuthenticationError::Refused(error.failed_check())
            })?,
        };
        self.check_peer_posture(&secondary)?;
        // The source token comes from the same issuer, so its kind is
        // settled under the same declarations.
        let secondary_client = secondary
            .claims
            .azp
            .as_deref()
            .or(secondary.claims.client_id.as_deref());
        let secondary_kind = caller_kind(
            &facts.declared,
            secondary_client,
            &secondary.claims,
            &ClaimNames::default(),
        )
        .map_err(|error| {
            declare_caller_remedy(
                match error {
                    CallerKindError::Conflict => OidcError::ActorKindConflict,
                    CallerKindError::Claim(_) => OidcError::ActorKindMalformed,
                }
                .remedy(false),
            );
            AuthenticationError::Refused(FailedCheck::ActorKind)
        })?;
        refuse_identity_only(&secondary_kind, &secondary.scopes).map_err(|error| {
            declare_caller_remedy(error.remedy(false));
            AuthenticationError::Refused(error.failed_check())
        })?;
        for (verified, kind, audience_ok) in [
            (
                &primary.token,
                primary.kind,
                has_one_audience(primary.token.claims.aud.as_ref()),
            ),
            (
                &secondary,
                secondary_kind,
                matches!(secondary.claims.aud, Some(Audience::One(_))),
            ),
        ] {
            if !audience_ok {
                return Err(AuthenticationError::Refused(FailedCheck::TokenAudience));
            }
            if let Err(error) = check_human_source_token(verified, kind) {
                if error.failed_check() == FailedCheck::ActorKind {
                    declare_caller_remedy(Some(SOURCE_PAIR_KIND_REMEDY));
                }
                return Err(error);
            }
        }
        if primary.token.claims.iss != secondary.claims.iss
            || primary.token.claims.sub != secondary.claims.sub
        {
            return Err(AuthenticationError::Refused(FailedCheck::TokenClaims));
        }
        Ok(())
    }

    pub(crate) async fn verify_human_source_primary(
        &self,
        token: &str,
    ) -> Result<(), AuthenticationError> {
        let (caller, _) = self.verify_caller(token).await?;
        if !has_one_audience(caller.token.claims.aud.as_ref()) {
            return Err(AuthenticationError::Refused(FailedCheck::TokenAudience));
        }
        check_human_source_token(&caller.token, caller.kind)
    }

    #[must_use]
    pub fn with_delegated_staff_readers(
        mut self,
        readers: BTreeMap<String, crate::DelegatedStaffReaderConfig>,
    ) -> Self {
        self.delegated_staff_readers = readers;
        self
    }

    #[cfg(test)]
    async fn authenticate_task_client(
        &self,
        token: &str,
        scope: &str,
        kind: ActorKind,
    ) -> Result<registry_platform_oidc::VerifiedToken, AuthenticationError> {
        Self::authorize_task_client(self.verify_caller(token).await?, scope, kind)
    }

    pub(crate) fn authorize_task_client(
        (caller, facts): (VerifiedCaller, &IssuerFacts),
        scope: &str,
        kind: ActorKind,
    ) -> Result<VerifiedToken, AuthenticationError> {
        let verified = caller.token;
        if !has_one_audience(verified.claims.aud.as_ref()) {
            return Err(AuthenticationError::Refused(FailedCheck::TokenAudience));
        }
        if verified.claims.extra.contains_key("act") {
            return Err(AuthenticationError::Refused(FailedCheck::Delegation));
        }
        if !verified.scopes.iter().any(|value| value == scope) {
            declare_scope_refusal(&facts.scope_claim, Some(scope), None);
            return Err(AuthenticationError::Refused(FailedCheck::Scope));
        }
        if verified.matched_client_id().ok().flatten().is_none() {
            return Err(AuthenticationError::Refused(FailedCheck::TokenClient));
        }
        if caller.kind.kind() != Some(kind) {
            return Err(AuthenticationError::Refused(FailedCheck::ActorKind));
        }
        if verified
            .claims
            .extra
            .keys()
            .any(|key| key.starts_with("registry_grant_"))
        {
            return Err(AuthenticationError::Refused(FailedCheck::TaskGrantClaims));
        }
        Ok(verified)
    }

    pub async fn authenticate(
        &self,
        token: &str,
        selected_profile: &str,
    ) -> Result<ActorContext, AuthenticationError> {
        const ALL_ROLES: &[CaseworkActsAs] = &[
            CaseworkActsAs::Staff,
            CaseworkActsAs::Supervisor,
            CaseworkActsAs::Administrator,
            CaseworkActsAs::Requester,
            CaseworkActsAs::Operator,
            CaseworkActsAs::Recovery,
        ];
        match self
            .authenticate_for_roles(token, Some(selected_profile), ALL_ROLES, RequesterFit::Any)
            .await
        {
            Ok(actor) => Ok(actor),
            Err(RouteAuthError::Auth(error)) => Err(error),
            Err(RouteAuthError::Ambiguous(_)) => {
                unreachable!("explicit profile selection cannot be ambiguous")
            }
        }
    }

    /// Authenticate a request for a route that admits `admitted_roles` and
    /// constrains implicit `Requester` candidates with `requester_fit`.
    ///
    /// When `selected_profile` is `Some`, only that declared profile is
    /// evaluated (provided the verifying issuer entry may reach it). When
    /// `selected_profile` is `None`, every declared profile that the issuer
    /// entry reaches and whose `actsAs` is in `admitted_roles` is evaluated
    /// against the verified token claims and static route-fit constraints
    /// alone: one admitting profile is selected; several admitting profiles
    /// pick the `default: true` profile if it is among them or answer
    /// [`RouteAuthError::Ambiguous`] with their sorted ids; zero admitting
    /// profiles answer with the generic `profile.not-authorized`
    /// (`FailedCheck::AccessProfile`) refusal.
    pub async fn authenticate_for_roles(
        &self,
        token: &str,
        selected_profile: Option<&str>,
        admitted_roles: &[CaseworkActsAs],
        requester_fit: RequesterFit,
    ) -> Result<ActorContext, RouteAuthError> {
        let primary = self
            .verify_caller(token)
            .await
            .map_err(RouteAuthError::Auth)?;
        self.authorize_for_roles(primary, selected_profile, admitted_roles, requester_fit)
    }

    pub(crate) fn authorize_for_roles(
        &self,
        (caller, facts): (VerifiedCaller, &IssuerFacts),
        selected_profile: Option<&str>,
        admitted_roles: &[CaseworkActsAs],
        requester_fit: RequesterFit,
    ) -> Result<ActorContext, RouteAuthError> {
        let verified = &caller.token;
        let matched_client = verified.matched_client_id().map_err(|_| {
            RouteAuthError::Auth(AuthenticationError::Refused(FailedCheck::TokenClient))
        })?;
        for reader in self.delegated_staff_readers.values() {
            if matched_client != Some(reader.client.as_str()) {
                continue;
            }
            if verified.claims.extra.contains_key("act") {
                return Err(RouteAuthError::Auth(AuthenticationError::Refused(
                    FailedCheck::Delegation,
                )));
            }
            if verified
                .scopes
                .iter()
                .any(|scope| scope == &reader.required_scope)
            {
                // The delegated read scope is refused here because it belongs to the
                // delegated path, so the line names no scope as required.
                declare_scope_refusal(&facts.scope_claim, None, None);
                return Err(RouteAuthError::Auth(AuthenticationError::Refused(
                    FailedCheck::Scope,
                )));
            }
        }
        let actual_scopes: BTreeSet<&str> = verified.scopes.iter().map(String::as_str).collect();
        if let Some(selected) = selected_profile {
            let profile = self
                .profiles
                .get(selected)
                .filter(|profile| facts.reaches_profile(&profile.id))
                .ok_or(RouteAuthError::Auth(AuthenticationError::Profile(
                    FailedCheck::AccessProfile,
                )))?;
            return match self.evaluate_profile(verified, caller.kind, &actual_scopes, profile) {
                Ok(actor) => {
                    clear_declared_scope();
                    Ok(actor)
                }
                Err((error, missing_scope)) => {
                    if error == AuthenticationError::Profile(FailedCheck::Scope) {
                        declare_scope_refusal(&facts.scope_claim, missing_scope, Some(&profile.id));
                    } else {
                        clear_declared_scope();
                    }
                    Err(RouteAuthError::Auth(error))
                }
            };
        }

        let mut admitted: Vec<(&AccessProfile, ActorContext)> = Vec::new();
        for profile in self.profiles.values().filter(|profile| {
            facts.reaches_profile(&profile.id) && admitted_roles.contains(&profile.acts_as)
        }) {
            if let Ok(actor) = self.evaluate_profile(verified, caller.kind, &actual_scopes, profile)
            {
                if self.fits_requester(&actor, requester_fit) {
                    admitted.push((profile, actor));
                }
            }
        }
        clear_declared_scope();
        if admitted.is_empty() {
            return Err(RouteAuthError::Auth(AuthenticationError::Profile(
                FailedCheck::AccessProfile,
            )));
        }
        if admitted.len() == 1 {
            return Ok(admitted.remove(0).1);
        }
        if let Some(position) = admitted.iter().position(|(profile, _)| profile.default) {
            return Ok(admitted.remove(position).1);
        }
        let ids = admitted
            .into_iter()
            .map(|(profile, _)| profile.id.clone())
            .collect();
        Err(RouteAuthError::Ambiguous(ids))
    }

    fn fits_requester(&self, actor: &ActorContext, requester_fit: RequesterFit) -> bool {
        if actor.role != CaseworkActsAs::Requester {
            return true;
        }
        match requester_fit {
            RequesterFit::Any => true,
            RequesterFit::TrustedProducer => self.is_trusted_producer(actor),
            RequesterFit::TrustedProducerOrInitiator => {
                self.is_trusted_producer(actor)
                    || self.initiator_profiles.contains(&actor.profile_id)
            }
        }
    }

    fn is_trusted_producer(&self, actor: &ActorContext) -> bool {
        self.trusted_producers.iter().any(|producer| {
            producer.profile == actor.profile_id
                && producer.issuer == actor.principal.issuer
                && producer.subject == actor.principal.subject
        })
    }

    fn evaluate_profile<'a>(
        &self,
        verified: &VerifiedToken,
        kind: CallerKind,
        actual_scopes: &BTreeSet<&str>,
        profile: &'a AccessProfile,
    ) -> Result<ActorContext, (AuthenticationError, Option<&'a str>)> {
        let requires_person = profile.acts_as != CaseworkActsAs::Requester
            || self.initiator_profiles.contains(&profile.id);
        if requires_person {
            if verified.claims.extra.contains_key("act") {
                return Err((AuthenticationError::Refused(FailedCheck::Delegation), None));
            }
            if verified
                .claims
                .extra
                .keys()
                .any(|key| key.starts_with("registry_grant_"))
            {
                return Err((
                    AuthenticationError::Refused(FailedCheck::TaskGrantClaims),
                    None,
                ));
            }
        }
        if !profile
            .required_scopes
            .iter()
            .all(|scope| actual_scopes.contains(scope.as_str()))
        {
            let missing = profile
                .required_scopes
                .iter()
                .map(String::as_str)
                .find(|scope| !actual_scopes.contains(scope));
            return Err((AuthenticationError::Profile(FailedCheck::Scope), missing));
        }
        if requires_person && !is_person(kind) {
            return Err((AuthenticationError::NotHuman(FailedCheck::ActorKind), None));
        }
        let principal = if profile.principal_claim == "sub" {
            verified.claims.sub.as_deref()
        } else {
            verified
                .claims
                .extra
                .get(&profile.principal_claim)
                .and_then(Value::as_str)
        }
        .filter(|value| !value.is_empty())
        .ok_or((AuthenticationError::Claims(FailedCheck::TokenClaims), None))?;
        let issuer = verified
            .claims
            .iss
            .as_deref()
            .filter(|issuer| !issuer.is_empty())
            .ok_or((AuthenticationError::Claims(FailedCheck::TokenClaims), None))?;
        Ok(ActorContext {
            principal: IssuerPrincipal {
                issuer: issuer.to_owned(),
                subject: principal.to_owned(),
            },
            profile_id: profile.id.clone(),
            role: profile.acts_as,
        })
    }
}

impl std::fmt::Debug for CaseworkAuthenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CaseworkAuthenticator")
            .field("issuers", &self.entries.keys())
            .field("profiles", &self.profiles.keys())
            .field(
                "delegated_staff_readers",
                &self.delegated_staff_readers.keys(),
            )
            .finish()
    }
}

/// Outcome of authenticating and selecting an access profile on one route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteAuthError {
    Auth(AuthenticationError),
    Ambiguous(Vec<String>),
}

fn has_one_audience(audience: Option<&Audience>) -> bool {
    match audience {
        Some(Audience::One(_)) => true,
        Some(Audience::Many(values)) => values.len() == 1,
        None => false,
    }
}

fn check_human_source_token(
    token: &VerifiedToken,
    kind: CallerKind,
) -> Result<(), AuthenticationError> {
    let claims = &token.claims;
    if claims.sub.as_deref().is_none_or(str::is_empty) {
        return Err(AuthenticationError::Refused(FailedCheck::TokenClaims));
    }
    if !is_person(kind) {
        return Err(AuthenticationError::Refused(FailedCheck::ActorKind));
    }
    registry_platform_oidc::refuse_delegated_token(token).map_err(|error| {
        declare_caller_remedy(error.remedy(false));
        AuthenticationError::Refused(error.failed_check())
    })?;
    if claims
        .extra
        .keys()
        .any(|key| key.starts_with("registry_grant_"))
    {
        return Err(AuthenticationError::Refused(FailedCheck::TaskGrantClaims));
    }
    Ok(())
}

/// Why authentication refused a request. Each variant names the check that
/// failed, which goes to the operator's counter and log and never to the
/// caller.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum AuthenticationError {
    /// A development-marked token refused under production posture.
    #[error("a development-marked bearer credential was refused in production")]
    DevelopmentAssertion,
    #[error("the bearer credential was refused")]
    Refused(FailedCheck),
    #[error("the selected Casework profile was refused")]
    Profile(FailedCheck),
    #[error("the verified identity is not a human session")]
    NotHuman(FailedCheck),
    #[error("the verified identity claims are invalid")]
    Claims(FailedCheck),
}

impl AuthenticationError {
    /// The check the request failed.
    #[must_use]
    pub const fn failed_check(self) -> FailedCheck {
        match self {
            Self::DevelopmentAssertion => FailedCheck::TaskGrantClaims,
            Self::Refused(check)
            | Self::Profile(check)
            | Self::NotHuman(check)
            | Self::Claims(check) => check,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use chrono::Utc;
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use registry_casework_core::{InboxPolicy, ProjectIdentity};
    use registry_platform_oidc::{AccessTokenAlgorithm, ActorKind, JwksFetcherConfig};
    use serde_json::json;

    const ISSUER: &str = "https://task-token.test";
    const AUDIENCE: &str = "urn:casework:test";
    const CLIENT: &str = "task-agent";
    const SECRET: &[u8] = b"01234567890123456789012345678901";

    #[tokio::test]
    async fn equivalent_profile_refusals_name_their_check_and_write_no_log_line() {
        use tracing::instrument::WithSubscriber;
        #[derive(Clone)]
        struct Writer(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = Writer(Arc::clone(&output));
        let subscriber = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .json()
                .without_time()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let mut p = project();
        p.access_profiles.push(AccessProfile {
            id: "staff".into(),
            label: None,
            description: None,
            principal_claim: "sub".into(),
            required_scopes: vec!["canary-private-scope".into()],
            acts_as: CaseworkActsAs::Staff,
            default: false,
        });
        let verifier = TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.into()],
            vec![Algorithm::HS256],
            vec!["at+jwt".into()],
        );
        let auth = build(&p, verifier, keys());
        let base = json!({"sub":"canary-private-subject","scope":"canary-private-scope"});
        let credential = token(base.clone());
        assert_eq!(
            auth.authenticate(&credential, "canary-private-profile")
                .with_subscriber(subscriber.clone())
                .await
                .unwrap_err(),
            AuthenticationError::Profile(FailedCheck::AccessProfile)
        );
        // A token without a kind is not a person's. A kind the token claims
        // but no reader can name refuses the token itself.
        for (kind, expected) in [
            (None, AuthenticationError::NotHuman(FailedCheck::ActorKind)),
            (
                Some(""),
                AuthenticationError::Refused(FailedCheck::ActorKind),
            ),
            (
                Some("canary-private-actor"),
                AuthenticationError::Refused(FailedCheck::ActorKind),
            ),
        ] {
            let mut claims = base.clone();
            if let Some(kind) = kind {
                claims["registry_actor_kind"] = json!(kind);
            }
            let credential = token(claims);
            assert_eq!(
                auth.authenticate(&credential, "staff")
                    .with_subscriber(subscriber.clone())
                    .await
                    .unwrap_err(),
                expected
            );
        }
        // Recording belongs to the HTTP boundary, which counts and logs each
        // refusal once by its check. The authenticator writes nothing.
        let rendered = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(rendered.is_empty(), "{rendered}");
    }

    fn project() -> CaseworkProject {
        CaseworkProject {
            api_version: registry_casework_core::CASEWORK_API_VERSION.to_owned(),
            kind: registry_casework_core::CASEWORK_KIND.to_owned(),
            project: ProjectIdentity::new("task-grant-fixture".parse().unwrap(), "1".to_owned()),
            access_profiles: Vec::new(),
            queues: Vec::new(),
            teams: Vec::new(),
            context_providers: Vec::new(),
            review_policies: Vec::new(),
            trusted_producers: Vec::new(),
            calendars: Vec::new(),
            clocks: Vec::new(),
            inbox: InboxPolicy::default(),
            task_templates: Vec::new(),
        }
    }

    fn keys() -> Arc<JwksFetcher> {
        Arc::new(JwksFetcher::new_static(
            serde_json::from_value(json!({"keys": [{
                "kty": "oct",
                "kid": "test",
                "alg": "HS256",
                "use": "sig",
                "k": URL_SAFE_NO_PAD.encode(SECRET),
            }]}))
            .unwrap(),
            JwksFetcherConfig::defaults(),
        ))
    }

    /// An authenticator with one issuer entry, `main`, that declares no kind.
    fn build(
        project: &CaseworkProject,
        verifier: TokenVerifierConfig,
        keys: Arc<JwksFetcher>,
    ) -> CaseworkAuthenticator {
        CaseworkAuthenticator::new(
            project,
            vec![CaseworkIssuerVerifier {
                id: "main".to_owned(),
                verifier,
                keys,
                declared: DeclaredKinds::None,
                access_profiles: None,
            }],
        )
        .expect("one issuer entry")
    }

    fn authenticator(assertion_issuers: BTreeMap<String, Vec<String>>) -> CaseworkAuthenticator {
        let verifier = TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.to_owned()],
            vec![Algorithm::HS256],
            vec!["at+jwt".to_owned()],
        )
        .with_scope_claim("scope")
        .with_allowed_clients(vec![CLIENT.to_owned()])
        .with_assertion_issuers(assertion_issuers);
        build(&project(), verifier, keys())
    }

    /// Sign a standing task-client access token, filling in the claims a real
    /// token always carries so a test only has to state what it varies.
    fn token(mut claims: Value) -> String {
        let now = Utc::now().timestamp();
        let object = claims.as_object_mut().unwrap();
        object.entry("iss").or_insert(json!(ISSUER));
        object.entry("aud").or_insert(json!(AUDIENCE));
        object.entry("iat").or_insert(json!(now));
        object.entry("exp").or_insert(json!(now + 300));
        signed_token(claims)
    }

    fn signed_token(claims: Value) -> String {
        signed_token_with_kid(claims, "test")
    }

    fn signed_token_with_kid(claims: Value, kid: &str) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(kid.to_owned());
        header.typ = Some("at+jwt".to_owned());
        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_secret(SECRET)).unwrap()
    }

    #[tokio::test]
    async fn call_context_verifier_is_available_with_the_verifying_issuer_facts() {
        use registry_platform_testing::{access_token_test_key, jwks_from_private_jwk};

        let document = jwks_from_private_jwk(&access_token_test_key(Algorithm::ES256));
        let verifier = CallContextVerifier::from_jwks_bytes(
            "https://session.example.test",
            document.to_string().as_bytes(),
        )
        .unwrap();
        let auth = authenticator(BTreeMap::new());
        assert!(auth.call_context.is_none());
        let auth = auth.with_call_context_verifier(Some(verifier));
        let primary = token(json!({
            "sub": "reviewer", "azp": CLIENT, "registry_actor_kind": "human",
            "scope": "casework:review", "aud": ["urn:test:other", AUDIENCE]
        }));
        let (_, facts) = auth.verify_caller(&primary).await.unwrap();
        assert_eq!(facts.source_config.audiences.as_slice(), [AUDIENCE]);
        assert_eq!(auth.call_context.as_ref().unwrap().key_set().len(), 1);
    }

    #[tokio::test]
    async fn source_session_requires_a_direct_person_with_one_audience() {
        let auth = authenticator(BTreeMap::new());
        let person = json!({
            "sub": "reviewer",
            "azp": CLIENT,
            "scope": "casework:review",
            "registry_actor_kind": "human",
        });
        for audience in [json!(AUDIENCE), json!([AUDIENCE])] {
            let mut claims = person.clone();
            claims["aud"] = audience;
            assert_eq!(
                auth.verify_human_source_primary(&token(claims)).await,
                Ok(())
            );
        }
        for (claim, value, failed_check) in [
            (
                "aud",
                json!([AUDIENCE, "urn:test:another-audience"]),
                FailedCheck::TokenAudience,
            ),
            (
                "registry_actor_kind",
                json!("service"),
                FailedCheck::ActorKind,
            ),
            (
                "act",
                json!({"sub": "another-person"}),
                FailedCheck::Delegation,
            ),
            (
                "registry_grant_id",
                json!("grant"),
                FailedCheck::TaskGrantClaims,
            ),
        ] {
            let mut claims = person.clone();
            claims[claim] = value;
            let error = auth
                .verify_human_source_primary(&token(claims))
                .await
                .unwrap_err();
            assert_eq!(error.failed_check(), failed_check, "{claim}");
        }
    }

    #[tokio::test]
    async fn a_source_token_whose_kind_is_not_human_names_the_kind_declarations_to_the_operator() {
        let verifier = TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.into()],
            vec![Algorithm::HS256],
            vec!["at+jwt".into()],
        )
        .with_allowed_clients(vec![CLIENT.into()]);
        let auth = CaseworkAuthenticator::new(
            &project(),
            vec![CaseworkIssuerVerifier {
                id: "main".to_owned(),
                verifier,
                keys: keys(),
                declared: DeclaredKinds::Clients(BTreeMap::from([(
                    CLIENT.to_owned(),
                    ActorKind::Human,
                )])),
                access_profiles: None,
            }],
        )
        .expect("one issuer entry")
        .with_human_source_audiences(BTreeMap::from([(
            "registry".into(),
            "urn:breg:source".into(),
        )]));
        // The person's Casework token is human by declaration. The source
        // token's client is declared nowhere.
        let primary =
            token(json!({"sub":"same-human", "client_id":CLIENT, "scope":"casework-review"}));
        for kind in [Value::Null, json!("service"), json!("canary-kind")] {
            let mut claims = json!({"aud":"urn:breg:source", "sub":"same-human", "client_id":"facility-registry"});
            if !kind.is_null() {
                claims["registry_actor_kind"] = kind.clone();
            }
            let source = token(claims);
            let (refused, remedy) = CALLER_REMEDY
                .scope(Cell::new(None), async {
                    let refused = auth
                        .verify_human_source_pair(&primary, &source, "registry")
                        .await
                        .unwrap_err();
                    (refused, CALLER_REMEDY.with(Cell::get))
                })
                .await;
            assert_eq!(
                refused,
                AuthenticationError::Refused(FailedCheck::ActorKind),
                "{kind}"
            );
            let remedy = remedy.unwrap_or_else(|| panic!("{kind}: no remedy"));
            assert!(remedy.contains("clientActorKinds"), "{kind}: {remedy}");
        }
    }

    #[tokio::test]
    async fn a_source_token_is_verified_by_the_entry_that_verified_its_casework_token() {
        const OTHER_ISSUER: &str = "https://other-token.test";
        // Both entries trust one key set, under two key ids. Only the other
        // entry refuses the key id `retired`.
        let jwks: Vec<Value> = ["test", "retired"]
            .into_iter()
            .map(|kid| {
                json!({
                    "kty": "oct",
                    "kid": kid,
                    "alg": "HS256",
                    "use": "sig",
                    "k": URL_SAFE_NO_PAD.encode(SECRET),
                })
            })
            .collect();
        let keys = Arc::new(JwksFetcher::new_static(
            serde_json::from_value(json!({ "keys": jwks })).unwrap(),
            JwksFetcherConfig::defaults(),
        ));
        let entry =
            |id: &str, issuer: &str, client: &str, revoked: &[&str]| CaseworkIssuerVerifier {
                id: id.to_owned(),
                verifier: TokenVerifierConfig::access_token_profile(
                    issuer,
                    vec![AUDIENCE.into()],
                    vec![Algorithm::HS256],
                    vec!["at+jwt".into()],
                )
                .with_allowed_clients(vec![client.to_owned()])
                .with_denied_kids(revoked.iter().map(|kid| (*kid).to_owned()).collect()),
                keys: Arc::clone(&keys),
                declared: DeclaredKinds::None,
                access_profiles: None,
            };
        let auth = CaseworkAuthenticator::new(
            &project(),
            vec![
                entry("main", ISSUER, "main-client", &[]),
                entry("other", OTHER_ISSUER, CLIENT, &["retired"]),
            ],
        )
        .expect("two issuer entries")
        .with_human_source_audiences(BTreeMap::from([(
            "registry".into(),
            "urn:breg:source".into(),
        )]));
        let primary = token(json!({
            "iss":OTHER_ISSUER, "sub":"same-human", "client_id":CLIENT,
            "scope":"casework-review", "registry_actor_kind":"human"
        }));
        let mut source = json!({
            "iss":OTHER_ISSUER, "aud":"urn:breg:source", "sub":"same-human",
            "client_id":"source-client", "scope":"source-only", "registry_actor_kind":"human"
        });
        auth.verify_human_source_pair(&primary, &token(source.clone()), "registry")
            .await
            .expect("the entry that verified the Casework token verifies its source token");
        let now = Utc::now().timestamp();
        let object = source.as_object_mut().unwrap();
        object.insert("iat".to_owned(), json!(now));
        object.insert("exp".to_owned(), json!(now + 300));
        assert_eq!(
            auth.verify_human_source_pair(
                &primary,
                &signed_token_with_kid(source, "retired"),
                "registry"
            )
            .await
            .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::TokenKey)
        );
    }

    #[tokio::test]
    async fn separate_human_source_pair_uses_raw_subject_and_independent_source_client() {
        let mut project = project();
        project.access_profiles.push(AccessProfile {
            id: "staff".into(),
            label: None,
            description: None,
            principal_claim: "casework_principal".into(),
            required_scopes: vec!["casework-review".into()],
            acts_as: CaseworkActsAs::Staff,
            default: false,
        });
        let verifier = TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.into()],
            vec![Algorithm::HS256],
            vec!["at+jwt".into()],
        )
        .with_allowed_clients(vec![CLIENT.into()])
        .with_max_token_lifetime(Some(std::time::Duration::from_secs(600)));
        let auth =
            build(&project, verifier, keys()).with_human_source_audiences(BTreeMap::from([(
                "registry".into(),
                "urn:breg:source".into(),
            )]));
        let primary_claims = json!({"sub":"same-human", "casework_principal":"casework-alias", "client_id":CLIENT, "scope":"casework-review", "registry_actor_kind":"human"});
        let source_claims = json!({"aud":"urn:breg:source", "sub":"same-human", "registry_principal":"source-alias", "client_id":"different-source-client", "scope":"source-only", "registry_actor_kind":"human"});
        let primary = token(primary_claims.clone());
        let source = token(source_claims.clone());
        assert_eq!(
            auth.authenticate(&primary, "staff")
                .await
                .unwrap()
                .principal
                .subject,
            "casework-alias"
        );
        auth.verify_human_source_pair(&primary, &source, "registry")
            .await
            .expect("separate client and principal aliases do not alter verified raw sub");
        assert!(auth
            .verify_human_source_pair(&primary, &source, "unknown")
            .await
            .is_err());
        let now = Utc::now().timestamp();
        for patch in [
            json!({"sub":"another-human"}),
            json!({"sub":null}),
            json!({"sub":["same-human"]}),
            json!({"iss":"https://other.example.test"}),
            json!({"aud":AUDIENCE}),
            json!({"aud":["urn:breg:source"]}),
            json!({"aud":["urn:breg:source",AUDIENCE]}),
            json!({"registry_actor_kind":"service"}),
            json!({"registry_actor_kind":null}),
            json!({"act":{"sub":"agent"}}),
            json!({"registry_grant_id":"grant"}),
            json!({"iat":now-7200,"exp":now-3600}),
            json!({"iat":now,"exp":now+1000}),
            json!({"nbf":now+3600}),
        ] {
            let mut claims = source_claims.clone();
            claims
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            assert!(
                auth.verify_human_source_pair(&primary, &token(claims), "registry")
                    .await
                    .is_err(),
                "source mutation must fail"
            );
        }
        let mut array_primary = primary_claims.clone();
        array_primary["aud"] = json!([AUDIENCE]);
        auth.verify_human_source_pair(&token(array_primary.clone()), &source, "registry")
            .await
            .expect("a one-element audience array on the Casework token is accepted");
        array_primary["aud"] = json!([AUDIENCE, "urn:test:another-audience"]);
        assert_eq!(
            auth.verify_human_source_pair(&token(array_primary), &source, "registry")
                .await,
            Err(AuthenticationError::Refused(FailedCheck::TokenAudience))
        );
        let mut other_primary = primary_claims.clone();
        other_primary["sub"] = json!("different-raw-sub");
        assert!(auth
            .verify_human_source_pair(&token(other_primary), &source, "registry")
            .await
            .is_err());
        // Same display principal cannot compensate for a different verified subject.
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("test".into());
        header.typ = Some("at+jwt".into());
        let mut signed = source_claims.clone();
        signed["iss"] = json!(ISSUER);
        signed["iat"] = json!(now);
        signed["exp"] = json!(now + 300);
        let wrong_key = jsonwebtoken::encode(
            &header,
            &signed,
            &EncodingKey::from_secret(b"different-signing-key-not-trusted"),
        )
        .unwrap();
        assert!(auth
            .verify_human_source_pair(&primary, &wrong_key, "registry")
            .await
            .is_err());
        let mut disallowed = header.clone();
        disallowed.alg = Algorithm::HS512;
        let wrong_algorithm =
            jsonwebtoken::encode(&disallowed, &signed, &EncodingKey::from_secret(SECRET)).unwrap();
        assert!(auth
            .verify_human_source_pair(&primary, &wrong_algorithm, "registry")
            .await
            .is_err());
        header.typ = Some("JWT".into());
        let wrong_type =
            jsonwebtoken::encode(&header, &signed, &EncodingKey::from_secret(SECRET)).unwrap();
        assert!(auth
            .verify_human_source_pair(&primary, &wrong_type, "registry")
            .await
            .is_err());
        let mut auth = auth;
        auth.entries
            .get_mut("main")
            .expect("the main entry")
            .source_config
            .denied_kids
            .insert("test".into());
        let auth = auth.with_human_source_audiences(BTreeMap::from([(
            "registry".into(),
            "urn:breg:source".into(),
        )]));
        auth.authenticate(&primary, "staff")
            .await
            .expect("primary policy unchanged by source key refusal");
        assert!(auth
            .verify_human_source_pair(&primary, &source, "registry")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn an_exchanged_source_token_leaves_its_assertion_authority_to_the_source() {
        const SOURCE_AUDIENCE: &str = "urn:breg:source";
        let auth = authenticator(BTreeMap::new()).with_human_source_audiences(BTreeMap::from([(
            "registry".into(),
            SOURCE_AUDIENCE.into(),
        )]));
        let primary_claims = json!({
            "sub": "same-human", "client_id": CLIENT, "scope": "casework-review",
            "registry_actor_kind": "human"
        });
        let source = token(json!({
            "aud": SOURCE_AUDIENCE, "sub": "same-human", "client_id": "source-client",
            "scope": "source-only", "registry_actor_kind": "human",
            "registry_assertion_issuer": "https://people.example.test"
        }));
        auth.verify_human_source_pair(&token(primary_claims.clone()), &source, "registry")
            .await
            .expect("Casework does not judge the source token's assertion authority");

        // The source's own verifier lists no authority, so it refuses the
        // token Casework let through.
        let source_service = TokenVerifier::new(
            TokenVerifierConfig::access_token_profile(
                ISSUER,
                vec![SOURCE_AUDIENCE.into()],
                vec![Algorithm::HS256],
                vec!["at+jwt".into()],
            ),
            keys(),
        );
        assert!(matches!(
            source_service.verify(&source).await,
            Err(OidcError::AssertionIssuerNotAllowed)
        ));

        // The Casework token itself keeps the rule.
        let mut exchanged_primary = primary_claims;
        exchanged_primary["registry_assertion_issuer"] = json!("https://people.example.test");
        assert_eq!(
            auth.verify_human_source_pair(&token(exchanged_primary), &source, "registry")
                .await
                .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::TokenAssertionIssuer)
        );
    }

    #[tokio::test]
    async fn human_source_pair_honors_scope_claim_and_refuses_identity_only_tokens() {
        let mut project = project();
        project.access_profiles.push(AccessProfile {
            id: "staff".into(),
            label: None,
            description: None,
            principal_claim: "casework_principal".into(),
            required_scopes: vec!["casework-review".into()],
            acts_as: CaseworkActsAs::Staff,
            default: false,
        });
        let verifier = TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.into()],
            vec![Algorithm::HS256],
            vec!["at+jwt".into()],
        )
        .with_scope_claim("scp")
        .with_allowed_clients(vec![CLIENT.into()]);
        let auth =
            build(&project, verifier, keys()).with_human_source_audiences(BTreeMap::from([(
                "registry".into(),
                "urn:breg:source".into(),
            )]));
        let primary = token(json!({
            "sub": "same-human",
            "casework_principal": "casework-alias",
            "client_id": CLIENT,
            "scp": "casework-review",
            "registry_actor_kind": "human"
        }));
        // Source token uses the issuer entry's configured scopeClaim ("scp") and
        // has a non-scope application claim named "scope".
        let source_custom_scope = token(json!({
            "aud": "urn:breg:source",
            "sub": "same-human",
            "client_id": "source-client",
            "scp": "breg:review",
            "scope": {"unit": "north"},
            "registry_actor_kind": "human"
        }));
        auth.verify_human_source_pair(&primary, &source_custom_scope, "registry")
            .await
            .expect("source verifier must use the issuer entry's configured scopeClaim");

        // Identity-only source token under DeclaredKinds::None must be refused.
        for scopes in ["openid profile email", "openid", ""] {
            let identity_only = token(json!({
                "aud": "urn:breg:source",
                "sub": "same-human",
                "client_id": "source-client",
                "scp": scopes,
                "registry_actor_kind": "human"
            }));
            assert_eq!(
                auth.verify_human_source_pair(&primary, &identity_only, "registry")
                    .await,
                Err(AuthenticationError::Refused(FailedCheck::ActorKind)),
                "identity-only source scopes {scopes:?} must be refused"
            );
        }
    }

    #[tokio::test]
    async fn separate_human_source_refusals_name_the_check_that_failed() {
        let auth = authenticator(BTreeMap::new()).with_human_source_audiences(BTreeMap::from([(
            "registry".into(),
            "urn:breg:source".into(),
        )]));
        let primary_claims = json!({"sub":"same-human", "client_id":CLIENT, "scope":"casework-review", "registry_actor_kind":"human"});
        let source_claims = json!({"aud":"urn:breg:source", "sub":"same-human", "client_id":"source-client", "scope":"source-only", "registry_actor_kind":"human"});
        let primary = token(primary_claims.clone());
        auth.verify_human_source_pair(&primary, &token(source_claims.clone()), "registry")
            .await
            .expect("the pair is the same human");
        assert_eq!(
            auth.verify_human_source_pair(&primary, &token(source_claims.clone()), "unknown")
                .await
                .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::AccessProfile)
        );
        assert_eq!(
            auth.verify_human_source_pair(&primary, "not-a-token", "registry")
                .await
                .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::CredentialMalformed)
        );
        for (patch, expected) in [
            (json!({"sub":"another-human"}), FailedCheck::TokenClaims),
            (json!({"aud":AUDIENCE}), FailedCheck::TokenAudience),
            (
                json!({"aud":["urn:breg:source"]}),
                FailedCheck::TokenAudience,
            ),
            (
                json!({"iss":"https://other.example.test"}),
                FailedCheck::TokenIssuer,
            ),
            (
                json!({"registry_actor_kind":"service"}),
                FailedCheck::ActorKind,
            ),
            (
                json!({"registry_actor_kind":"person"}),
                FailedCheck::ActorKind,
            ),
            (json!({"registry_actor_kind":null}), FailedCheck::ActorKind),
            (json!({"act":{"sub":"agent"}}), FailedCheck::Delegation),
            (json!({"may_act":{"sub":"agent"}}), FailedCheck::Delegation),
            (
                json!({"cnf":{"jkt":"thumbprint"}}),
                FailedCheck::SenderConstraint,
            ),
            (
                json!({"registry_grant_id":"grant"}),
                FailedCheck::TaskGrantClaims,
            ),
        ] {
            let mut claims = source_claims.clone();
            claims
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            let (refused, remedy) = CALLER_REMEDY
                .scope(Cell::new(None), async {
                    let refused = auth
                        .verify_human_source_pair(&primary, &token(claims), "registry")
                        .await
                        .unwrap_err();
                    (refused, CALLER_REMEDY.with(Cell::get))
                })
                .await;
            assert_eq!(refused, AuthenticationError::Refused(expected), "{patch}");
            if expected == FailedCheck::Delegation {
                assert_eq!(
                    remedy,
                    OidcError::DelegationNotAccepted.remedy(false),
                    "delegated source token must record the shared delegation remedy: {patch}"
                );
            } else if expected == FailedCheck::SenderConstraint {
                assert_eq!(
                    remedy,
                    OidcError::SenderConstrained.remedy(false),
                    "sender-constrained source token must record the shared cnf remedy: {patch}"
                );
            }
        }
    }

    #[tokio::test]
    async fn separate_human_source_refusals_never_log_credentials_or_subjects() {
        use tracing::instrument::WithSubscriber;
        #[derive(Clone)]
        struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, value: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(value);
                Ok(value.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = output.clone();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .json()
                .without_time()
                .with_ansi(false)
                .with_writer(move || Capture(captured.clone()))
                .finish(),
        );
        let auth = authenticator(BTreeMap::new()).with_human_source_audiences(BTreeMap::from([(
            "registry".into(),
            "urn:breg:source".into(),
        )]));
        let primary = token(
            json!({"sub":"primary-human-canary", "client_id":CLIENT, "scope":"casework-review", "registry_actor_kind":"human"}),
        );
        let source = token(
            json!({"aud":"urn:breg:source", "sub":"different-source-human-canary", "client_id":"source-client-canary", "registry_actor_kind":"human"}),
        );
        assert!(auth
            .verify_human_source_pair(&primary, &source, "registry")
            .with_subscriber(dispatch)
            .await
            .is_err());
        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        for canary in [
            primary.as_str(),
            source.as_str(),
            "primary-human-canary",
            "different-source-human-canary",
            "source-client-canary",
        ] {
            assert!(!logs.contains(canary));
        }
    }

    #[tokio::test]
    async fn a_standing_client_credentials_token_without_an_assertion_issuer_claim_is_accepted_while_assertion_issuers_are_configured(
    ) {
        let mut assertion_issuers = BTreeMap::new();
        assertion_issuers.insert(
            CLIENT.to_owned(),
            vec!["https://exchange.example.test".to_owned()],
        );
        let authenticator = authenticator(assertion_issuers);
        let credential = token(json!({
            "azp": CLIENT,
            "scope": "task-grant",
            "registry_actor_kind": "service",
        }));
        let verified = authenticator
            .authenticate_task_client(&credential, "task-grant", ActorKind::Service)
            .await
            .expect("a standing client-credentials token carries no assertion-issuer claim");
        assert!(!verified
            .claims
            .extra
            .contains_key(registry_platform_oidc::ASSERTION_ISSUER_CLAIM));
    }

    #[tokio::test]
    async fn a_token_asserting_an_authority_the_client_is_not_listed_for_is_refused_while_the_listed_authority_is_accepted(
    ) {
        let mut assertion_issuers = BTreeMap::new();
        assertion_issuers.insert(
            CLIENT.to_owned(),
            vec!["https://exchange.example.test".to_owned()],
        );
        let authenticator = authenticator(assertion_issuers);

        let disallowed = token(json!({
            "azp": CLIENT,
            "scope": "task-grant",
            "registry_actor_kind": "service",
            "registry_assertion_issuer": "https://unlisted-authority.example.test",
        }));
        let result = authenticator
            .authenticate_task_client(&disallowed, "task-grant", ActorKind::Service)
            .await;
        assert_eq!(
            result.unwrap_err(),
            AuthenticationError::Refused(FailedCheck::TokenAssertionIssuer)
        );

        let allowed = token(json!({
            "azp": CLIENT,
            "scope": "task-grant",
            "registry_actor_kind": "service",
            "registry_assertion_issuer": "https://exchange.example.test",
        }));
        authenticator
            .authenticate_task_client(&allowed, "task-grant", ActorKind::Service)
            .await
            .expect("the listed assertion authority is accepted");
    }

    #[tokio::test]
    async fn an_exchanged_token_is_refused_when_assertion_issuers_is_omitted() {
        let authenticator = authenticator(BTreeMap::new());
        let exchanged = token(json!({
            "azp": CLIENT,
            "scope": "task-grant",
            "registry_actor_kind": "service",
            "registry_assertion_issuer": "https://exchange.example.test",
        }));
        let result = authenticator
            .authenticate_task_client(&exchanged, "task-grant", ActorKind::Service)
            .await;
        assert_eq!(
            result.unwrap_err(),
            AuthenticationError::Refused(FailedCheck::TokenAssertionIssuer)
        );
    }

    fn delegated_authenticator() -> CaseworkAuthenticator {
        let mut project = project();
        project.access_profiles.push(AccessProfile {
            id: "staff".into(),
            label: None,
            description: None,
            principal_claim: "sub".into(),
            required_scopes: vec!["casework:staff".into()],
            acts_as: CaseworkActsAs::Staff,
            default: false,
        });
        project.access_profiles.push(AccessProfile {
            id: "requester-overlap".into(),
            label: None,
            description: None,
            principal_claim: "sub".into(),
            required_scopes: vec!["casework:staff".into()],
            acts_as: CaseworkActsAs::Requester,
            default: false,
        });
        build(&project, delegated_verifier(), keys())
            .with_delegated_staff_readers(delegated_readers())
    }

    const ASSERTION_ISSUER: &str = "https://people.example.test";

    fn delegated_verifier() -> TokenVerifierConfig {
        TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.to_owned()],
            vec![Algorithm::HS256],
            vec!["at+jwt".to_owned()],
        )
        .with_scope_claim("scope")
        .with_allowed_clients(vec![CLIENT.to_owned()])
        .with_assertion_issuers(BTreeMap::from([(
            CLIENT.to_owned(),
            vec![ASSERTION_ISSUER.to_owned()],
        )]))
    }

    fn delegated_readers() -> BTreeMap<String, crate::DelegatedStaffReaderConfig> {
        BTreeMap::from([
            (
                "staff-mcp".to_owned(),
                crate::DelegatedStaffReaderConfig {
                    profile: "staff".to_owned(),
                    client: CLIENT.to_owned(),
                    actor_subject: "registry-mcp".to_owned(),
                    assertion_issuer: ASSERTION_ISSUER.to_owned(),
                    required_scope: "casework:staff:delegated-read".to_owned(),
                    maximum_token_lifetime_seconds: 300,
                    source_profiles: vec!["review-agent".to_owned()],
                    represented_human: represented_human(),
                },
            ),
            (
                "other-reader".to_owned(),
                crate::DelegatedStaffReaderConfig {
                    profile: "staff".to_owned(),
                    client: CLIENT.to_owned(),
                    actor_subject: "registry-mcp".to_owned(),
                    assertion_issuer: ASSERTION_ISSUER.to_owned(),
                    required_scope: "casework:other-delegated-read".to_owned(),
                    maximum_token_lifetime_seconds: 300,
                    source_profiles: vec!["review-agent".to_owned()],
                    represented_human: represented_human(),
                },
            ),
        ])
    }

    /// The claim the issuer carries through the exchange about the person a
    /// delegated token represents.
    fn represented_human() -> crate::RepresentedHumanConfig {
        crate::RepresentedHumanConfig {
            claim: "registry_subject_actor_kind".to_owned(),
            value: "human".to_owned(),
        }
    }

    /// A delegated token. A claim given as `null` is left out.
    fn delegated_token(mut claims: Value) -> String {
        let object = claims.as_object_mut().unwrap();
        object.entry("azp").or_insert(json!(CLIENT));
        object.entry("sub").or_insert(json!("officer-7"));
        object
            .entry("scope")
            .or_insert(json!("casework:staff casework:staff:delegated-read"));
        object
            .entry("registry_actor_kind")
            .or_insert(json!("human"));
        object
            .entry("registry_subject_actor_kind")
            .or_insert(json!("human"));
        object
            .entry("registry_assertion_issuer")
            .or_insert(json!(ASSERTION_ISSUER));
        object.entry("act").or_insert(json!({
            "iss": ISSUER,
            "sub": "registry-mcp"
        }));
        object.retain(|_, value| !value.is_null());
        token(claims)
    }

    pub(crate) mod call_context {
        use super::*;
        use axum::body::{to_bytes, Body};
        use axum::http::{Request, StatusCode};
        use registry_platform_authcommon::RefusalRecorder;
        use registry_platform_config::{
            DeclaredPosture, Posture, PostureReport, PostureSource, SecretProvider, SecretResolver,
        };
        use registry_platform_oidc::call_context::{
            ActingForContext, CallContextCall, CallContextFunction, CallContextPerson,
            CallContextSigner, CallContextSigningInput, ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER,
            TXN_TOKEN_HEADER,
        };
        use registry_platform_testing::{access_token_test_key, jwks_from_private_jwk};
        use tower::ServiceExt as _;

        const PRODUCER_ISSUER: &str = "https://identity.standalone.example.test";
        const PRODUCER_AUDIENCE: &str = "urn:casework:producer";
        const POLICIES: &str = "/v1/review-policies?accessProfile=requester";
        const DELEGATED: &str = "/v1/delegated-staff/review-tasks?limit=0";
        const STATUS: &str = "/v1/task-grants/01234567-89ab-4cde-89ab-0123456789ab/status";

        pub(crate) fn session() -> (CallContextSigner, CallContextVerifier) {
            let key = access_token_test_key(Algorithm::ES256);
            let document = jwks_from_private_jwk(&key);
            let signer =
                CallContextSigner::from_private_jwk("https://session.example.test", key).unwrap();
            let verifier = CallContextVerifier::from_jwks_bytes(
                signer.trust_domain(),
                document.to_string().as_bytes(),
            )
            .unwrap();
            (signer, verifier)
        }

        // As in caller_contract, the pool stays unopened. The policy list only
        // reads the project. Delegated reads check the limit after authentication
        // and grant status checks for a task authority before querying the store.
        fn unconnected_store() -> crate::PostgresStore {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().canonicalize().unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            let url = path.join("database-url");
            std::fs::write(
                &url,
                format!(
                    "postgresql://casework@{}:9/casework",
                    std::net::Ipv4Addr::LOCALHOST
                ),
            )
            .unwrap();
            std::fs::set_permissions(&url, std::fs::Permissions::from_mode(0o600)).unwrap();
            let secrets = SecretResolver::new([SecretProvider::File], &path).unwrap();
            crate::PostgresStore::connect_runtime(
                &crate::DatabaseConfig {
                    runtime_url_ref: "secret:file/database-url".into(),
                    migration_url_ref: "secret:file/database-url".into(),
                    ca_bundle_ref: None,
                    transport: None,
                },
                &secrets,
                None,
            )
            .unwrap()
        }

        fn app(verifier: Option<CallContextVerifier>) -> axum::Router {
            app_for(standalone(), verifier, unconnected_store())
        }

        fn standalone() -> CaseworkProject {
            CaseworkProject::from_slice(include_bytes!(
                "../../../products/casework/examples/standalone-decision/casework.yaml"
            ))
            .unwrap()
        }

        fn app_for(
            project: CaseworkProject,
            verifier: Option<CallContextVerifier>,
            store: crate::PostgresStore,
        ) -> axum::Router {
            app_with_recorder(
                project,
                verifier,
                store,
                Posture::Production,
                Arc::new(RefusalRecorder::new("casework").unwrap()),
            )
        }

        fn app_with_recorder(
            project: CaseworkProject,
            verifier: Option<CallContextVerifier>,
            store: crate::PostgresStore,
            posture: Posture,
            recorder: Arc<RefusalRecorder>,
        ) -> axum::Router {
            let entry = |id: &str, verifier| CaseworkIssuerVerifier {
                id: id.into(),
                verifier,
                keys: keys(),
                declared: DeclaredKinds::None,
                access_profiles: None,
            };
            let producer = TokenVerifierConfig::access_token_profile(
                PRODUCER_ISSUER,
                vec![PRODUCER_AUDIENCE.into()],
                vec![Algorithm::HS256],
                vec!["at+jwt".into()],
            )
            .with_allowed_clients(vec![CLIENT.into()]);
            let auth = CaseworkAuthenticator::new(
                &project,
                vec![
                    entry("main", delegated_verifier()),
                    entry("producer", producer),
                ],
            )
            .unwrap()
            .with_delegated_staff_readers(delegated_readers())
            .with_call_context_verifier(verifier);
            crate::router_with_recorder(
                crate::HttpState {
                    posture: PostureReport::new(DeclaredPosture {
                        posture,
                        source: PostureSource::Flag,
                    }),
                    service: crate::CaseworkService::new(store, project.clone(), []).unwrap(),
                    project: Arc::new(project),
                    authenticator: Arc::new(auth),
                },
                recorder,
            )
        }

        fn producer(id: &str) -> String {
            token(json!({
                "iss": PRODUCER_ISSUER, "aud": [AUDIENCE, PRODUCER_AUDIENCE],
                "sub": "requester", "client_id": CLIENT, "registry_actor_kind": "service",
                "scope": "casework:request casework:staff", "jti": id,
            }))
        }

        pub(crate) fn input(audience: &str) -> CallContextSigningInput {
            CallContextSigningInput {
                call_id: "0123456789abcdef0123456789abcdef".into(),
                audience: audience.into(),
                call: CallContextCall::PersonFunction {
                    person: CallContextPerson {
                        sign_in_issuer: ASSERTION_ISSUER.into(),
                        sign_in: "staff".into(),
                        subject: "signed-in-person".into(),
                    },
                    function: CallContextFunction {
                        function: "list-policies".into(),
                        service: "reviews".into(),
                        declaration_digest: format!("sha256:{}", "a".repeat(64)),
                    },
                    service_role: Some("requester".into()),
                    acting_for: None,
                },
            }
        }

        async fn get(
            app: &axum::Router,
            path: &str,
            bearer: &str,
            headers: &[(&str, &str)],
        ) -> (StatusCode, Value) {
            let mut request =
                Request::get(path).header("authorization", format!("Bearer {bearer}"));
            if path == DELEGATED {
                request = request.header("registry-casework-delegated-reader", "staff-mcp");
            }
            for &(name, value) in headers {
                request = request.header(name, value);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            let body = serde_json::from_slice(&bytes).unwrap();
            (status, body)
        }

        // Compare only the public status and problem code. A successful policy
        // response has no code, so it cannot pass a refusal assertion.
        async fn outcome(
            app: &axum::Router,
            path: &str,
            bearer: &str,
            headers: &[(&str, &str)],
        ) -> (u16, Value) {
            let (status, body) = get(app, path, bearer, headers).await;
            assert!(body.get("failedCheck").is_none());
            (
                status.as_u16(),
                body.get("code").cloned().unwrap_or(Value::Null),
            )
        }

        fn txn(value: &str) -> (&'static str, &str) {
            (TXN_TOKEN_HEADER, value)
        }

        mod request_audit {
            use super::*;
            use registry_platform_audit::{
                derive_client_pseudonym, derive_principal_pseudonym, AuditKeyHasher,
            };
            use registry_platform_oidc::call_context::{
                access_token_hash, CallContextService, RunCorrelation,
            };

            const REQUEST_ID: &str = "01234567-89ab-4cde-89ab-0123456789ab";
            const TRACE: &str = "fedcba9876543210fedcba9876543210";

            fn audited_app(
                verifier: CallContextVerifier,
            ) -> (axum::Router, crate::AuditCapture, AuditKeyHasher) {
                let (audit, capture) = crate::audit::tests::keyed_capture();
                let keys = audit.identifiers();
                let store = unconnected_store().with_audit(audit);
                (app_for(standalone(), Some(verifier), store), capture, keys)
            }

            async fn post_blank_note(
                app: &axum::Router,
                bearer: &str,
                headers: &[(&str, &str)],
            ) -> axum::response::Response {
                let mut request = Request::post(format!(
                    "/v1/review-requests/{REQUEST_ID}/notes?accessProfile=requester"
                ))
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/json")
                .header("idempotency-key", "note-canary");
                for &(name, value) in headers {
                    request = request.header(name, value);
                }
                let body = Body::from(r#"{"audience":"requester","note":" "}"#);
                app.clone()
                    .oneshot(request.body(body).unwrap())
                    .await
                    .unwrap()
            }

            // A producer's blank note fails after request audit but before the
            // first database access, leaving the real unfinished response.
            async fn blank_note(
                app: &axum::Router,
                bearer: &str,
                headers: &[(&str, &str)],
            ) -> String {
                let response = post_blank_note(app, bearer, headers).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                let trace =
                    registry_platform_httpsec::response_trace_id(response.headers()).unwrap();
                let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
                let problem: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(problem["code"], "request.invalid");
                assert_eq!(problem["traceId"], trace.as_str());
                trace.to_string()
            }

            fn note_record(keys: &AuditKeyHasher) -> Value {
                let principal = serde_json::to_string(&(PRODUCER_ISSUER, "requester")).unwrap();
                json!({
                    "event": "casework.review-note-added",
                    "profileId": "requester",
                    "principalPseudonym": keys.audit_reference_hash("casework-principal-v1", "", &principal).unwrap(),
                    "reviewRequestPseudonym": keys.audit_reference_hash("casework-reference-v1", "reviewRequestId", REQUEST_ID).unwrap(),
                })
            }

            fn refusal_app(
                posture: Posture,
            ) -> (axum::Router, crate::AuditCapture, Arc<RefusalRecorder>) {
                let (_, verifier) = session();
                let (audit, capture) = crate::audit::tests::keyed_capture();
                let recorder = Arc::new(RefusalRecorder::new("casework").unwrap());
                let app = app_with_recorder(
                    standalone(),
                    Some(verifier),
                    unconnected_store().with_audit(audit),
                    posture,
                    Arc::clone(&recorder),
                );
                (app, capture, recorder)
            }

            #[tokio::test]
            async fn invalid_call_context_is_operator_only_in_both_postures() {
                use crate::problem::{type_uri, ProblemCode};
                use registry_platform_testing::CapturedDiagnosticLogs;
                use tracing::instrument::WithSubscriber;

                let primary = producer("private-producer");
                let parent = format!("00-{TRACE}-1234567890abcdef-01");
                let headers = [
                    txn("private-context"),
                    txn("private-context"),
                    ("traceparent", parent.as_str()),
                ];
                for posture in [Posture::Development, Posture::Production] {
                    let (app, capture, recorder) = refusal_app(posture);
                    let logs = CapturedDiagnosticLogs::default();
                    let response = post_blank_note(&app, &primary, &headers)
                        .with_subscriber(logs.subscriber())
                        .await;
                    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                    assert!(!response.headers().contains_key("www-authenticate"));
                    for header in response.headers().values() {
                        let value = header.to_str().unwrap();
                        assert!(!value.contains("duplicate-header"));
                        assert!(!value.contains("private-") && !value.contains(&primary));
                    }
                    let bytes = to_bytes(response.into_body(), 16_384).await.unwrap();
                    let body: Value = serde_json::from_slice(&bytes).unwrap();
                    assert!(body.get("failedCheck").is_none(), "{posture:?}");
                    let problem = ProblemCode::CallContextInvalid;
                    let expected = json!({
                        "type": type_uri("call-context.invalid"),
                        "title": problem.title(),
                        "status": 400,
                        "detail": problem.detail(),
                        "code": "call-context.invalid",
                        "traceId": TRACE,
                    });
                    assert!(
                        body == expected,
                        "unexpected {posture:?} call context problem"
                    );
                    assert!(capture.entries().is_empty());
                    assert_eq!(recorder.counter().get(&["credential-malformed"]), Some(1));
                    let total: u64 = FailedCheck::ALL
                        .iter()
                        .map(|check| recorder.counter().get(&[check.as_str()]).unwrap_or(0))
                        .sum();
                    assert_eq!(total, 1);
                    let logged = logs.text();
                    for private in [primary.as_str(), "private-", REQUEST_ID, "note-canary"] {
                        assert!(!logged.contains(private));
                    }
                    let line: Value = serde_json::from_str(&logged).expect("one refusal log line");
                    assert_eq!(line["fields"]["decision"], "refused");
                    assert_eq!(line["fields"]["failed_check"], "credential-malformed");
                    assert_eq!(line["fields"]["trace_id"], TRACE);
                    assert_eq!(line["fields"]["remedy"], "duplicate-header");
                }
            }

            #[tokio::test]
            async fn malformed_bearer_and_unsupported_party_keep_development_detail() {
                use tracing::instrument::WithSubscriber;

                let primary = producer("private-producer");
                for posture in [Posture::Development, Posture::Production] {
                    let (app, capture, _) = refusal_app(posture);
                    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
                    // A malformed bearer shares the invalid context's check.
                    // It still gets a challenge and development detail.
                    for (bearer, status, code, check) in [
                        (
                            "private-bearer value",
                            401,
                            "authentication.refused",
                            "credential-malformed",
                        ),
                        (primary.as_str(), 403, "acting-for.unsupported", "operation"),
                    ] {
                        let response =
                            post_blank_note(&app, bearer, &[(ACTING_FOR_HEADER, "private-party")])
                                .with_subscriber(logs.subscriber())
                                .await;
                        assert_eq!(response.status().as_u16(), status);
                        if status == 401 {
                            assert_eq!(response.headers()["www-authenticate"], "Bearer");
                        } else {
                            assert!(!response.headers().contains_key("www-authenticate"));
                        }
                        let bytes = to_bytes(response.into_body(), 16_384).await.unwrap();
                        let body: Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(body["code"], code);
                        if posture == Posture::Development {
                            assert_eq!(body["failedCheck"], check);
                        } else {
                            assert!(body.get("failedCheck").is_none());
                        }
                        let rendered = body.to_string();
                        assert!(!rendered.contains("private-") && !rendered.contains(&primary));
                    }
                    assert!(capture.entries().is_empty());
                    let logged = logs.text();
                    assert_eq!(logged.lines().count(), 2);
                    assert!(!logged.contains("private-") && !logged.contains(&primary));
                }
            }

            #[tokio::test]
            async fn allowlist_keeps_call_context() {
                let (signer, verifier) = session();
                let (app, capture, keys) = audited_app(verifier);
                let primary = producer("note-producer");
                let person = input(PRODUCER_AUDIENCE);
                let service = CallContextSigningInput {
                    call_id: "abcdef0123456789abcdef0123456789".into(),
                    audience: PRODUCER_AUDIENCE.into(),
                    call: CallContextCall::ServiceFunction {
                        service: CallContextService::QueuedWebhook {
                            client: "webhook-client".into(),
                            caller_role: Some("runner".into()),
                            run: RunCorrelation {
                                id: "run-1".into(),
                                step: "annotate".into(),
                                attempt: 2,
                            },
                            event_id: "event-1".into(),
                        },
                        function: CallContextFunction {
                            function: "add-note".into(),
                            service: "reviews".into(),
                            declaration_digest: format!("sha256:{}", "b".repeat(64)),
                        },
                        service_role: Some("requester".into()),
                    },
                };
                let parent = format!("00-{TRACE}-1234567890abcdef-01");
                let signed = signer.sign(&person, &primary, 60).await.unwrap();
                let queued = signer.sign(&service, &primary, 60).await.unwrap();
                let person_headers = [txn(signed.as_str()), ("traceparent", parent.as_str())];
                let service_headers = [txn(queued.as_str()), ("traceparent", "malformed")];
                let (page_trace, hook_trace) = tokio::join!(
                    blank_note(&app, &primary, &person_headers),
                    blank_note(&app, &primary, &service_headers),
                );
                assert_eq!(page_trace, TRACE);
                assert_ne!(hook_trace, TRACE);
                let entries = capture.entries();
                assert_eq!(entries.len(), 4);
                let written = serde_json::to_string(&entries).unwrap();
                for private in [
                    ASSERTION_ISSUER,
                    "signed-in-person",
                    "webhook-client",
                    CLIENT,
                    PRODUCER_ISSUER,
                    REQUEST_ID,
                    "note-canary",
                    &primary,
                    signed.as_str(),
                    queued.as_str(),
                    &access_token_hash(&primary),
                ] {
                    assert!(!written.contains(private));
                }
                assert_eq!(
                    entries
                        .iter()
                        .filter(|entry| entry["phase"] == "request"
                            && entry["record"]["callContext"].is_object())
                        .count(),
                    2,
                    "both verified requests must publish callContext"
                );
                for (trace, context) in [
                    (
                        page_trace,
                        json!({
                            "callerKind": "person", "via": "page", "callId": person.call_id,
                            "function": "list-policies", "declarationDigest": format!("sha256:{}", "a".repeat(64)),
                            "signIn": "staff", "serviceRole": "requester",
                            "principalPseudonym": derive_principal_pseudonym(&keys, ASSERTION_ISSUER, "signed-in-person").unwrap(),
                        }),
                    ),
                    (
                        hook_trace,
                        json!({
                            "callerKind": "service", "via": "webhook", "callId": service.call_id,
                            "function": "add-note", "declarationDigest": format!("sha256:{}", "b".repeat(64)),
                            "callerRole": "runner", "serviceRole": "requester",
                            "runId": "run-1", "runStep": "annotate", "runAttempt": 2, "webhookEventId": "event-1",
                            "clientPseudonym": derive_client_pseudonym(&keys, "webhook-client").unwrap(),
                        }),
                    ),
                ] {
                    let mut expected = note_record(&keys);
                    expected["traceId"] = json!(trace);
                    expected["callContext"] = context;
                    assert!(
                        entries.iter().any(|entry| entry["phase"] == "request" && entry["record"] == expected),
                        "wrong audit facts for {trace}"
                    );
                }
            }

            #[tokio::test]
            async fn response_and_unfinished_omit_call_context() {
                let (signer, verifier) = session();
                let (app, capture, _) = audited_app(verifier);
                let primary = producer("note-producer");
                let signed = signer
                    .sign(&input(PRODUCER_AUDIENCE), &primary, 60)
                    .await
                    .unwrap();
                blank_note(&app, &primary, &[txn(signed.as_str())]).await;
                let entries = capture.entries();
                assert_eq!(entries.len(), 2);
                assert_eq!(entries[0]["phase"], "request");
                assert_eq!(entries[1]["phase"], "response");
                assert!(entries
                    .iter()
                    .all(|entry| entry["schema"] == "registry-casework-audit/v1"));
                assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
                assert!(
                    entries[1]["record"]
                        == json!({
                            "event": "casework.review-note-added", "outcome": "unfinished"
                        })
                );
            }

            #[tokio::test]
            async fn absent_context_record_unchanged() {
                let (signer, verifier) = session();
                let (app, capture, keys) = audited_app(verifier);
                let primary = producer("note-producer");
                let signed = signer
                    .sign(&input(PRODUCER_AUDIENCE), &primary, 60)
                    .await
                    .unwrap();
                let first = blank_note(&app, &primary, &[txn(signed.as_str())]).await;
                let next = blank_note(&app, &primary, &[]).await;
                assert_ne!(first, next);
                let entries = capture.entries();
                assert_eq!(entries.len(), 4);
                assert_eq!(entries[2]["phase"], "request");
                let mut record = entries[2]["record"].clone();
                let trace = record.as_object_mut().unwrap().remove("traceId");
                assert!(
                    record == note_record(&keys),
                    "only the producer and request attribution remain"
                );
                assert!(
                    trace == Some(json!(next)),
                    "missing effective traceId without context"
                );
            }
        }

        #[tokio::test]
        async fn collection_probe_reports_each_context_refusal_once_before_the_page_limit() {
            use registry_platform_testing::CapturedDiagnosticLogs;
            use tracing::instrument::WithSubscriber;

            let (_, verifier) = session();
            let app = app(Some(verifier));
            let primary = token(json!({
                "sub": "private-reviewer", "client_id": CLIENT, "registry_actor_kind": "human",
                "scope": "casework:staff",
            }));
            let path = "/v1/review-tasks?limit=0";
            let logs = CapturedDiagnosticLogs::default();
            for (header, status, code, check) in [
                (
                    txn("private-context"),
                    400,
                    "call-context.invalid",
                    "credential-malformed",
                ),
                (
                    (ACTING_FOR_ACTOR_HEADER, "private-actor"),
                    403,
                    "acting-for.unsupported",
                    "operation",
                ),
            ] {
                let (actual, body) = get(&app, path, &primary, &[header])
                    .with_subscriber(logs.subscriber())
                    .await;
                assert_eq!(actual.as_u16(), status);
                assert_eq!(body["code"], code);
                assert!(body.get("failedCheck").is_none());
                assert!(!body.to_string().contains("private-"));
                let lines = logs.text();
                assert!(!lines.contains("private-") && !lines.contains(&primary));
                let line: Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
                assert_eq!(line["fields"]["failed_check"], check);
                assert_eq!(line["fields"]["trace_id"], body["traceId"]);
            }
            assert_eq!(logs.text().lines().count(), 2);
        }

        #[tokio::test]
        async fn source_admission_binds_only_the_primary_and_preserves_the_head_challenge() {
            use registry_casework_core::{SOURCE_AUTHORIZATION_HEADER, SOURCE_PROFILE_HEADER};

            let project = CaseworkProject::load(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../products/casework/examples/canonical-review/casework.yaml"
            ))
            .unwrap();
            let (signer, verifier) = session();
            let app = app_for(project, Some(verifier), unconnected_store());
            let primary = token(json!({
                "sub": "reviewer", "registry_principal": "reviewer", "client_id": CLIENT,
                "registry_actor_kind": "human", "scope": "casework:staff",
            }));
            let source = token(json!({"aud": "urn:breg:source", "sub": "reviewer"}));
            let valid = signer.sign(&input(AUDIENCE), &primary, 60).await.unwrap();
            let wrong = signer.sign(&input(AUDIENCE), &source, 60).await.unwrap();
            let path = "/v1/review-tasks?accessProfile=staff";
            let profile = (SOURCE_PROFILE_HEADER, "reviewer");
            let credential = format!("Bearer {source}");
            let pair = (SOURCE_AUTHORIZATION_HEADER, credential.as_str());
            // Both the collection probe and the handler authenticate here.
            // The next request must start with an empty context.
            let own = "/v1/review-tasks/own-decisions?limit=0";
            assert_eq!(
                outcome(&app, own, &primary, &[txn(valid.as_str())]).await,
                (400, json!("request.limit-out-of-range"))
            );
            assert_eq!(
                outcome(&app, own, &primary, &[txn(wrong.as_str())]).await,
                (400, json!("call-context.invalid"))
            );
            assert_eq!(
                outcome(&app, path, &primary, &[profile, txn(valid.as_str())]).await,
                (401, json!("source-authorization.required"))
            );
            // No provider is registered. Only a context bound to the primary
            // may get as far as the provider lookup.
            assert_eq!(
                outcome(&app, path, &primary, &[profile, pair, txn(valid.as_str())]).await,
                (401, json!("authentication.refused"))
            );
            assert_eq!(
                outcome(&app, path, &primary, &[profile, pair, txn(wrong.as_str())]).await,
                (400, json!("call-context.invalid"))
            );
            for (context, status) in [(valid.as_str(), 401), (wrong.as_str(), 400)] {
                let request = Request::head(path)
                    .header("authorization", format!("Bearer {primary}"))
                    .header(profile.0, profile.1)
                    .header(TXN_TOKEN_HEADER, context)
                    .body(Body::empty())
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status().as_u16(), status);
                assert_eq!(
                    response.headers().contains_key("www-authenticate"),
                    status == 401
                );
            }
        }

        #[tokio::test]
        async fn optional_context_preserves_the_bearer_identity_and_authority() {
            let (signer, verifier) = session();
            let primary = producer("first");
            let signed = signer
                .sign(&input(PRODUCER_AUDIENCE), &primary, 60)
                .await
                .unwrap();
            let context = [txn(signed.as_str())];
            let unconfigured = app(None);
            let configured = app(Some(verifier));
            let baseline = get(&unconfigured, POLICIES, &primary, &[]).await;
            assert_eq!(baseline.0, StatusCode::OK);
            // Only the trusted producer's issuer and subject can list this policy.
            assert_eq!(baseline.1[0]["identity"]["id"], "decision");
            let ignored = get(&unconfigured, POLICIES, &primary, &[txn("malformed")]).await;
            assert_eq!(ignored, baseline);
            assert_eq!(get(&configured, POLICIES, &primary, &[]).await, baseline);
            assert_eq!(
                get(&configured, POLICIES, &primary, &context).await,
                baseline
            );
            // The service bearer has the staff scope but is not a person.
            let staff = "/v1/casework?accessProfile=staff";
            assert_eq!(
                outcome(&configured, staff, &primary, &context).await,
                (403, json!("profile.not-human"))
            );
        }

        #[tokio::test]
        async fn context_binds_to_the_audience_of_the_verifying_issuer_entry() {
            let (signer, verifier) = session();
            let app = app(Some(verifier));
            let primary = producer("first");
            // The first JWT audience belongs to the first issuer. The producer
            // entry verified this token against the second audience.
            let wrong = signer.sign(&input(AUDIENCE), &primary, 60).await.unwrap();
            assert_eq!(
                outcome(&app, POLICIES, &primary, &[txn(wrong.as_str())]).await,
                (400, json!("call-context.invalid"))
            );
        }

        #[tokio::test]
        async fn context_binds_to_the_exact_primary_bearer_even_for_the_same_producer() {
            let (signer, verifier) = session();
            let app = app(Some(verifier));
            let signed = signer
                .sign(&input(PRODUCER_AUDIENCE), &producer("first"), 60)
                .await
                .unwrap();
            let other = producer("second");
            assert_eq!(
                outcome(&app, POLICIES, &other, &[txn(signed.as_str())]).await,
                (400, json!("call-context.invalid"))
            );
        }

        #[tokio::test]
        async fn duplicate_valid_context_headers_are_invalid() {
            let (signer, verifier) = session();
            let app = app(Some(verifier));
            let primary = producer("first");
            let signed = signer
                .sign(&input(PRODUCER_AUDIENCE), &primary, 60)
                .await
                .unwrap();
            let duplicate = [txn(signed.as_str()); 2];
            assert_eq!(
                outcome(&app, POLICIES, &primary, &duplicate).await,
                (400, json!("call-context.invalid"))
            );
        }

        #[tokio::test]
        async fn invalid_context_precedes_the_party_refusal() {
            let (_, verifier) = session();
            let app = app(Some(verifier));
            let headers = [txn("malformed"), (ACTING_FOR_HEADER, "party")];
            assert_eq!(
                outcome(&app, POLICIES, &producer("first"), &headers).await,
                (400, json!("call-context.invalid"))
            );
        }

        #[tokio::test]
        async fn unsupported_product_refuses_party_header_with_and_without_context_key() {
            let (_, verifier) = session();
            let primary = producer("first");
            let mut observed = Vec::new();
            for app in [app(None), app(Some(verifier))] {
                for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
                    for headers in [&[(name, "party")][..], &[(name, ""); 2]] {
                        observed.push(outcome(&app, POLICIES, &primary, headers).await);
                    }
                }
            }
            assert_eq!(observed, vec![(403, json!("acting-for.unsupported")); 8]);
        }

        #[tokio::test]
        async fn signed_party_without_a_party_header_is_invalid() {
            let (signer, verifier) = session();
            let app = app(Some(verifier));
            let primary = token(json!({
                "sub": "signed-in-person", "client_id": CLIENT, "registry_actor_kind": "human",
                "scope": "casework:staff",
            }));
            let call = CallContextSigningInput {
                call: CallContextCall::DirectPageParty {
                    person: CallContextPerson {
                        sign_in_issuer: ISSUER.into(),
                        sign_in: "staff".into(),
                        subject: "signed-in-person".into(),
                    },
                    acting_for: ActingForContext {
                        register: "urn:example:register".into(),
                        party: "01234567-89ab-4cde-89ab-0123456789ab".into(),
                    },
                },
                ..input(AUDIENCE)
            };
            let signed = signer.sign(&call, &primary, 60).await.unwrap();
            let headers = [txn(signed.as_str())];
            assert_eq!(
                outcome(&app, "/v1/casework", &primary, &headers).await,
                (400, json!("call-context.invalid"))
            );
        }

        #[tokio::test]
        async fn all_three_paths_verify_the_bearer_before_context_and_party() {
            let (_, verifier) = session();
            let app = app(Some(verifier));
            let untrusted = token(json!({"iss": "https://unknown.example.test", "sub": "unknown"}));
            let headers = [txn("malformed"), (ACTING_FOR_HEADER, "")];
            for path in [POLICIES, DELEGATED, STATUS] {
                assert_eq!(
                    outcome(&app, path, &untrusted, &headers).await,
                    (401, json!("authentication.refused")),
                    "{path}"
                );
            }
        }

        async fn service_refusals(path: &str, primary: &str, after_auth: (u16, Value)) {
            let (signer, verifier) = session();
            let app = app(Some(verifier));
            let signed = signer.sign(&input(AUDIENCE), primary, 60).await.unwrap();
            let valid = [txn(signed.as_str())];
            let invalid = [txn("malformed")];
            let party = [(ACTING_FOR_HEADER, "party")];
            assert_eq!(
                [
                    outcome(&app, path, primary, &valid).await,
                    outcome(&app, path, primary, &invalid).await,
                    outcome(&app, path, primary, &party).await,
                ],
                [
                    after_auth,
                    (400, json!("call-context.invalid")),
                    (403, json!("acting-for.unsupported")),
                ],
                "{path}"
            );
        }

        #[tokio::test]
        async fn delegated_staff_checks_context_before_the_page_limit() {
            let primary = delegated_token(json!({"registry_actor_kind":"service"}));
            service_refusals(
                DELEGATED,
                &primary,
                (400, json!("request.limit-out-of-range")),
            )
            .await;
        }

        #[tokio::test]
        async fn task_client_checks_context_before_task_authority() {
            let primary = token(json!({
                "client_id": CLIENT, "scope": "casework:grants:status", "registry_actor_kind": "service",
            }));
            service_refusals(STATUS, &primary, (403, json!("operation.not-authorized"))).await;
        }
    }

    async fn access_token_results(
        auth: &CaseworkAuthenticator,
        mark: &serde_json::Map<String, Value>,
    ) -> [Result<(), AuthenticationError>; 5] {
        fn marked(mut claims: Value, mark: &serde_json::Map<String, Value>) -> Value {
            claims.as_object_mut().unwrap().extend(mark.clone());
            claims
        }

        let primary = json!({
            "sub": "officer-7", "client_id": CLIENT,
            "scope": "casework:staff", "registry_actor_kind": "human"
        });
        let source = json!({
            "aud": "urn:breg:source", "sub": "officer-7", "client_id": "source-client",
            "scope": "breg:review", "registry_actor_kind": "human"
        });
        let marked_primary = token(marked(primary.clone(), mark));
        let marked_source = token(marked(source.clone(), mark));
        let task_client = token(marked(
            json!({"client_id": CLIENT, "scope": "task-grant", "registry_actor_kind": "service"}),
            mark,
        ));
        let delegated = delegated_token(marked(json!({}), mark));
        [
            auth.authenticate(&marked_primary, "staff").await.map(drop),
            auth.verify_human_source_pair(&marked_primary, &token(source), "registry")
                .await,
            auth.verify_human_source_pair(&token(primary), &marked_source, "registry")
                .await,
            auth.authenticate_task_client(&task_client, "task-grant", ActorKind::Service)
                .await
                .map(drop),
            auth.authenticate_staff_read(&delegated, "staff-mcp", Some("review-agent"))
                .await
                .map(drop),
        ]
    }

    fn posture_test_authenticator() -> CaseworkAuthenticator {
        delegated_authenticator().with_human_source_audiences(BTreeMap::from([(
            "registry".into(),
            "urn:breg:source".into(),
        )]))
    }

    fn development_mark() -> serde_json::Map<String, Value> {
        serde_json::Map::from_iter([(
            registry_platform_oidc::POSTURE_CLAIM.to_owned(),
            json!("development"),
        )])
    }

    #[tokio::test]
    async fn production_refuses_development_access_tokens_on_every_oidc_path() {
        let auth = posture_test_authenticator();
        assert_eq!(
            access_token_results(&auth, &Default::default()).await,
            [Ok(()); 5]
        );
        assert_eq!(
            access_token_results(&auth, &development_mark()).await,
            [Err(AuthenticationError::DevelopmentAssertion); 5]
        );
        assert_eq!(
            AuthenticationError::DevelopmentAssertion.failed_check(),
            FailedCheck::TaskGrantClaims
        );
    }

    #[tokio::test]
    async fn development_accepts_development_access_tokens_on_every_oidc_path() {
        let auth = posture_test_authenticator().with_peer_policy(PeerPolicy::AcceptDevelopmentPeer);
        assert_eq!(
            access_token_results(&auth, &development_mark()).await,
            [Ok(()); 5]
        );
    }

    #[tokio::test]
    async fn a_delegated_token_whose_represented_human_claim_matches_is_admitted_on_staff_read() {
        let auth = delegated_authenticator();
        // The token's own kind is the gateway's. The binding reads the
        // represented person from the claim it names.
        for own_kind in [json!("service"), json!("agent"), Value::Null] {
            let credential = delegated_token(json!({"registry_actor_kind": own_kind}));
            let reader = auth
                .authenticate_staff_read(&credential, "staff-mcp", Some("review-agent"))
                .await
                .unwrap_or_else(|error| panic!("{own_kind}: {error:?}"));
            assert_eq!(reader.principal_for_test().subject, "officer-7");
        }
    }

    #[tokio::test]
    async fn a_delegated_token_without_the_represented_human_claim_or_with_another_value_is_refused(
    ) {
        let auth = delegated_authenticator();
        for represented in [
            Value::Null,
            json!("service"),
            json!("Human"),
            json!(""),
            json!(true),
        ] {
            // A human kind on the token itself does not stand for the
            // represented person.
            let credential = delegated_token(json!({
                "registry_actor_kind": "human",
                "registry_subject_actor_kind": represented
            }));
            assert_eq!(
                auth.authenticate_staff_read(&credential, "staff-mcp", Some("review-agent"))
                    .await
                    .unwrap_err(),
                AuthenticationError::NotHuman(FailedCheck::ActorKind),
                "{represented}"
            );
        }
    }

    #[tokio::test]
    async fn delegated_staff_read_is_separate_from_human_authentication() {
        let auth = delegated_authenticator();
        let credential = delegated_token(json!({}));
        let reader = auth
            .authenticate_staff_read(&credential, "staff-mcp", Some("review-agent"))
            .await
            .expect("the exact delegated reader is accepted");
        assert_eq!(reader.principal_for_test().subject, "officer-7");
        assert_eq!(
            auth.authenticate(&credential, "staff").await.unwrap_err(),
            AuthenticationError::Refused(FailedCheck::Delegation)
        );
        assert_eq!(
            auth.authenticate(&credential, "requester-overlap")
                .await
                .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::Delegation)
        );
        let delegated_actor_without_reader_scope = delegated_token(json!({
            "scope": "casework:staff"
        }));
        assert_eq!(
            auth.authenticate(&delegated_actor_without_reader_scope, "requester-overlap")
                .await
                .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::Delegation)
        );
        let second_policy = delegated_token(json!({
            "scope": "casework:staff casework:other-delegated-read"
        }));
        assert_eq!(
            auth.authenticate(&second_policy, "requester-overlap")
                .await
                .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::Delegation)
        );
        let stripped = token(json!({
            "azp": CLIENT,
            "sub": "officer-7",
            "scope": "casework:staff casework:staff:delegated-read",
            "registry_actor_kind": "service"
        }));
        assert_eq!(
            auth.authenticate(&stripped, "requester-overlap")
                .await
                .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::Scope)
        );
        let credential = delegated_token(json!({"aud": [AUDIENCE]}));
        auth.authenticate_staff_read(&credential, "staff-mcp", Some("review-agent"))
            .await
            .expect("one exact audience in the JWT array form is accepted");
    }

    #[tokio::test]
    async fn delegated_staff_read_refuses_changed_actor_scope_lifetime_and_source_profile() {
        let auth = delegated_authenticator();
        let now = Utc::now().timestamp();
        auth.authenticate_staff_read(
            &delegated_token(json!({
                "scope":"openid casework:staff casework:staff:delegated-read casework:unrelated"
            })),
            "staff-mcp",
            Some("review-agent"),
        )
        .await
        .expect("unrelated extra scopes grant no delegated route authority and are accepted");
        for (claims, expected) in [
            (
                json!({"act":{"iss":ISSUER,"sub":"other"}}),
                AuthenticationError::Refused(FailedCheck::Delegation),
            ),
            (
                json!({"act":{"iss":ISSUER,"sub":"registry-mcp","act":{"sub":"nested"}}}),
                AuthenticationError::Refused(FailedCheck::Delegation),
            ),
            (
                json!({"scope":"casework:staff:delegated-read"}),
                AuthenticationError::Profile(FailedCheck::Scope),
            ),
            (
                json!({"scope":"casework:staff"}),
                AuthenticationError::Profile(FailedCheck::Scope),
            ),
            (
                json!({"scope":"casework:staff casework:staff casework:staff:delegated-read"}),
                AuthenticationError::Profile(FailedCheck::Scope),
            ),
            (
                json!({"iat":now,"exp":now+301}),
                AuthenticationError::Refused(FailedCheck::TokenTime),
            ),
            (
                json!({"registry_grant_id":"not-allowed"}),
                AuthenticationError::Refused(FailedCheck::TaskGrantClaims),
            ),
            (
                json!({"aud":[AUDIENCE, AUDIENCE]}),
                AuthenticationError::Refused(FailedCheck::TokenAudience),
            ),
        ] {
            let credential = delegated_token(claims);
            assert_eq!(
                auth.authenticate_staff_read(&credential, "staff-mcp", Some("review-agent"))
                    .await
                    .unwrap_err(),
                expected
            );
        }
        let credential = delegated_token(json!({}));
        assert_eq!(
            auth.authenticate_staff_read(&credential, "staff-mcp", Some("other-source"))
                .await
                .unwrap_err(),
            AuthenticationError::Profile(FailedCheck::AccessProfile)
        );
    }

    #[tokio::test]
    async fn delegated_staff_reader_accepts_rfc_actor_and_rejects_actor_substitution() {
        let auth = delegated_authenticator();
        for act in [
            json!({"sub":"registry-mcp"}),
            json!({"iss":ISSUER,"sub":"registry-mcp"}),
            json!({"sub":"registry-mcp","client_id":"registry-mcp"}),
        ] {
            auth.authenticate_staff_read(
                &delegated_token(json!({"act":act})),
                "staff-mcp",
                Some("review-agent"),
            )
            .await
            .expect("the current actor is identified without requiring a nonstandard shape");
        }
        for act in [
            json!({"iss":"https://other-issuer.example.test","sub":"registry-mcp"}),
            json!({"sub":"other-gateway"}),
            json!({"sub":"registry-mcp","act":{"sub":"prior-gateway"}}),
        ] {
            assert_eq!(
                auth.authenticate_staff_read(
                    &delegated_token(json!({"act":act})),
                    "staff-mcp",
                    Some("review-agent"),
                )
                .await
                .unwrap_err(),
                AuthenticationError::Refused(FailedCheck::Delegation)
            );
        }
    }

    #[tokio::test]
    async fn delegated_reader_admits_only_the_bound_actor() {
        let auth = delegated_authenticator();

        let bound = delegated_token(json!({"act": {"iss": ISSUER, "sub": "registry-mcp"}}));
        let reader = auth
            .authenticate_staff_read(&bound, "staff-mcp", Some("review-agent"))
            .await
            .expect("the bound actor is admitted through verify_with_delegation");
        assert_eq!(reader.principal_for_test().subject, "officer-7");

        // An unbound actor, a nested actor, and a may_act token are all refused
        // at delegation verification, and general Casework routes refuse even
        // the bound actor.
        for claims in [
            json!({"act": {"iss": ISSUER, "sub": "another-actor"}}),
            json!({"act": {"iss": ISSUER, "sub": "registry-mcp", "act": {"sub": "prior"}}}),
            json!({"act": null, "may_act": {"sub": "registry-mcp"}}),
        ] {
            assert_eq!(
                auth.authenticate_staff_read(
                    &delegated_token(claims),
                    "staff-mcp",
                    Some("review-agent"),
                )
                .await
                .unwrap_err(),
                AuthenticationError::Refused(FailedCheck::Delegation)
            );
        }
        assert_eq!(
            auth.authenticate(&bound, "staff").await.unwrap_err(),
            AuthenticationError::Refused(FailedCheck::Delegation)
        );

        // Sender-constrained tokens carrying `cnf` are refused on both
        // delegated staff reads and ordinary routes.
        let cnf_bound = delegated_token(json!({
            "act": {"iss": ISSUER, "sub": "registry-mcp"},
            "cnf": {"jkt": "thumbprint"},
        }));
        assert_eq!(
            auth.authenticate_staff_read(&cnf_bound, "staff-mcp", Some("review-agent"))
                .await
                .unwrap_err(),
            AuthenticationError::Refused(FailedCheck::SenderConstraint)
        );
        assert_eq!(
            auth.authenticate(&cnf_bound, "staff").await.unwrap_err(),
            AuthenticationError::Refused(FailedCheck::SenderConstraint)
        );
    }

    #[tokio::test]
    async fn delegated_staff_read_negative_cases_name_their_check_and_write_no_log_line() {
        use registry_platform_testing::CapturedDiagnosticLogs;
        use tracing::instrument::WithSubscriber;

        struct NegativeCase {
            name: &'static str,
            credential: String,
            policy: &'static str,
            source_profile: Option<&'static str>,
            expected_error: AuthenticationError,
            default_off: bool,
        }

        let now = Utc::now().timestamp();
        let without_act = token(json!({
            "azp": CLIENT,
            "sub": "canary-human-without-act",
            "scope": "casework:staff casework:staff:delegated-read",
            "registry_actor_kind": "human",
            "registry_assertion_issuer": "https://people.example.test"
        }));
        let missing_iat = signed_token(json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "azp": CLIENT,
            "sub": "canary-missing-iat",
            "exp": now + 300,
            "scope": "casework:staff casework:staff:delegated-read",
            "registry_actor_kind": "human",
            "registry_assertion_issuer": "https://people.example.test",
            "act": {"iss": ISSUER, "sub": "registry-mcp"}
        }));
        let cases = vec![
            NegativeCase {
                name: "human credential without delegated actor",
                credential: without_act,
                policy: "staff-mcp",
                source_profile: Some("review-agent"),
                expected_error: AuthenticationError::Refused(FailedCheck::Delegation),
                default_off: false,
            },
            NegativeCase {
                name: "wrong client",
                credential: delegated_token(json!({"azp": "canary-wrong-client"})),
                policy: "staff-mcp",
                source_profile: Some("review-agent"),
                expected_error: AuthenticationError::Refused(FailedCheck::TokenAssertionIssuer),
                default_off: false,
            },
            NegativeCase {
                name: "wrong assertion issuer",
                credential: delegated_token(json!({
                    "registry_assertion_issuer": "https://canary-wrong-assertion.example.test"
                })),
                policy: "staff-mcp",
                source_profile: Some("review-agent"),
                expected_error: AuthenticationError::Refused(FailedCheck::TokenAssertionIssuer),
                default_off: false,
            },
            NegativeCase {
                name: "represented person not human",
                credential: delegated_token(json!({"registry_subject_actor_kind": "service"})),
                policy: "staff-mcp",
                source_profile: Some("review-agent"),
                expected_error: AuthenticationError::NotHuman(FailedCheck::ActorKind),
                default_off: false,
            },
            NegativeCase {
                name: "missing issued-at time",
                credential: missing_iat,
                policy: "staff-mcp",
                source_profile: Some("review-agent"),
                expected_error: AuthenticationError::Refused(FailedCheck::TokenTime),
                default_off: false,
            },
            NegativeCase {
                name: "unknown delegated reader policy",
                credential: delegated_token(json!({"sub": "canary-unknown-policy"})),
                policy: "canary-unknown-policy",
                source_profile: Some("review-agent"),
                expected_error: AuthenticationError::Refused(FailedCheck::Delegation),
                default_off: false,
            },
            NegativeCase {
                name: "unconfigured delegated reader",
                credential: delegated_token(json!({"sub": "canary-default-off"})),
                policy: "staff-mcp",
                source_profile: Some("review-agent"),
                expected_error: AuthenticationError::Refused(FailedCheck::Delegation),
                default_off: true,
            },
            NegativeCase {
                name: "unlisted source profile",
                credential: delegated_token(json!({"sub": "canary-source-profile"})),
                policy: "staff-mcp",
                source_profile: Some("canary-unlisted-source"),
                expected_error: AuthenticationError::Profile(FailedCheck::AccessProfile),
                default_off: false,
            },
        ];

        for case in cases {
            let mut auth = delegated_authenticator();
            if case.default_off {
                auth = auth.with_delegated_staff_readers(BTreeMap::new());
            }
            let captured = CapturedDiagnosticLogs::default();
            let result = auth
                .authenticate_staff_read(&case.credential, case.policy, case.source_profile)
                .with_subscriber(captured.subscriber())
                .await;
            assert_eq!(result.unwrap_err(), case.expected_error, "{}", case.name);
            // Recording belongs to the HTTP boundary. The authenticator
            // writes nothing, whatever the credential carries.
            assert_eq!(captured.text(), "", "{}", case.name);
        }
    }

    #[tokio::test]
    async fn compact_token_admission_refuses_a_malformed_token_as_malformed_and_writes_no_log_line()
    {
        use registry_platform_testing::{malformed_access_token_fixtures, CapturedDiagnosticLogs};
        use tracing::instrument::WithSubscriber;
        let captured = CapturedDiagnosticLogs::default();
        let subscriber = captured.subscriber();
        let tokens = malformed_access_token_fixtures();
        let auth = authenticator(BTreeMap::new());
        for _ in 0..3 {
            for token in &tokens {
                assert_eq!(
                    auth.authenticate(token, "requester")
                        .with_subscriber(subscriber.clone())
                        .await
                        .unwrap_err(),
                    AuthenticationError::Refused(FailedCheck::CredentialMalformed)
                );
                assert_eq!(
                    auth.authenticate_task_client(
                        token,
                        "casework:grants:status",
                        ActorKind::Service
                    )
                    .with_subscriber(subscriber.clone())
                    .await
                    .unwrap_err(),
                    AuthenticationError::Refused(FailedCheck::CredentialMalformed)
                );
            }
        }
        assert_eq!(captured.text(), "");
    }

    #[tokio::test]
    async fn separate_resource_rs256_and_es256_profiles_refuse_cross_resource_reuse() {
        for algorithm in [AccessTokenAlgorithm::RS256, AccessTokenAlgorithm::ES256]
            .map(AccessTokenAlgorithm::to_jsonwebtoken)
        {
            let key = registry_platform_testing::access_token_test_key(algorithm);
            let jwks = serde_json::from_value(json!({"keys":[key.public()]})).unwrap();
            let source = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
            let verifier = TokenVerifierConfig::access_token_profile(
                ISSUER,
                vec![AUDIENCE.to_owned()],
                vec![algorithm],
                vec!["at+jwt".to_owned()],
            )
            .with_scope_claim("scope")
            .with_allowed_clients(vec![CLIENT.to_owned()]);
            let mut p = project();
            p.access_profiles.push(AccessProfile {
                id: "staff".into(),
                label: None,
                description: None,
                principal_claim: "sub".into(),
                required_scopes: vec!["casework:staff".into()],
                acts_as: CaseworkActsAs::Staff,
                default: false,
            });
            let auth = build(&p, verifier, source);
            let now = Utc::now().timestamp();
            let claims = json!({"iss":ISSUER,"aud":AUDIENCE,"azp":CLIENT,"sub":"canary-person","scope":"casework:staff","registry_actor_kind":"human","iat":now,"exp":now+300});
            let sign = |claims: serde_json::Value, typ: &str| {
                registry_platform_testing::sign_compact_jwt_with_key(
                    &key,
                    typ,
                    "canary-resource-key",
                    claims,
                )
            };
            registry_platform_testing::assert_resource_audience_and_token_type_rules(
                &key,
                claims.clone(),
                |token: String| {
                    let auth = &auth;
                    async move { auth.authenticate(&token, "staff").await }
                },
                |error| matches!(error, AuthenticationError::Refused(_)),
            )
            .await;
            // A valid symmetric JWT is outside the asymmetric production baseline.
            let token = self::token(
                json!({"azp":CLIENT,"scope":"casework:staff","registry_actor_kind":"human"}),
            );
            assert_eq!(
                auth.authenticate(&token, "staff").await.unwrap_err(),
                AuthenticationError::Refused(FailedCheck::TokenAlgorithm)
            );
            // A kind no reader can name refuses the token itself.
            let mut wrong_actor = claims.clone();
            wrong_actor["registry_actor_kind"] = json!("canary-invalid-actor");
            let token = sign(wrong_actor, "at+jwt");
            assert_eq!(
                auth.authenticate(&token, "staff").await.unwrap_err(),
                AuthenticationError::Refused(FailedCheck::ActorKind)
            );
            // A token with no scope and no declared kind proves an identity,
            // not access, so it is refused before any profile is read.
            let mut missing = claims.clone();
            missing["scope"] = json!("");
            let token = sign(missing, "at+jwt");
            assert_eq!(
                auth.authenticate(&token, "staff").await.unwrap_err(),
                AuthenticationError::Refused(FailedCheck::ActorKind)
            );
            // A token whose scopes are all its own still meets the profile.
            let mut unrelated = claims.clone();
            unrelated["scope"] = json!("casework:unrelated");
            let token = sign(unrelated, "at+jwt");
            assert_eq!(
                auth.authenticate(&token, "staff").await.unwrap_err(),
                AuthenticationError::Profile(FailedCheck::Scope)
            );
        }
    }

    #[tokio::test]
    async fn production_refuses_development_marked_tokens() {
        let authority = "https://authority.example.test";
        let mut p = project();
        p.access_profiles.push(AccessProfile {
            id: "staff".into(),
            label: None,
            description: None,
            principal_claim: "sub".into(),
            required_scopes: vec!["casework:staff".into()],
            acts_as: CaseworkActsAs::Staff,
            default: false,
        });
        let verifier = TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.to_owned()],
            vec![Algorithm::HS256],
            vec!["at+jwt".to_owned()],
        )
        .with_scope_claim("scope")
        .with_allowed_clients(vec![CLIENT.to_owned()])
        .with_assertion_issuers(BTreeMap::from([(
            CLIENT.to_owned(),
            vec![authority.to_owned()],
        )]));
        let auth = build(&p, verifier, keys());
        let plain = token(json!({
            "sub": "reviewer-1",
            "azp": CLIENT,
            "scope": "casework:staff",
            "registry_actor_kind": "human"
        }));
        auth.authenticate(&plain, "staff").await.unwrap();

        let marked = token(json!({
            "sub": "reviewer-1",
            "azp": CLIENT,
            "scope": "casework:staff",
            "registry_actor_kind": "human",
            "registry_posture": "development"
        }));
        assert_eq!(
            auth.authenticate(&marked, "staff").await.unwrap_err(),
            AuthenticationError::DevelopmentAssertion
        );

        let exchanged = token(json!({
            "sub": "reviewer-1",
            "azp": CLIENT,
            "scope": "casework:staff",
            "registry_actor_kind": "human",
            "registry_assertion_issuer": authority,
            "registry_posture": "development"
        }));
        assert_eq!(
            auth.authenticate(&exchanged, "staff").await.unwrap_err(),
            AuthenticationError::DevelopmentAssertion
        );

        let dev = auth.with_peer_policy(PeerPolicy::AcceptDevelopmentPeer);
        dev.authenticate(&marked, "staff").await.unwrap();
        dev.authenticate(&exchanged, "staff").await.unwrap();
    }

    #[tokio::test]
    async fn production_refuses_development_marked_human_source_pair() {
        let verifier = TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.to_owned()],
            vec![Algorithm::HS256],
            vec!["at+jwt".to_owned()],
        )
        .with_allowed_clients(vec![CLIENT.to_owned()]);
        let auth = build(&project(), verifier, keys()).with_human_source_audiences(BTreeMap::from(
            [("registry".into(), "urn:breg:source".into())],
        ));
        let primary = token(json!({
            "sub": "reviewer-1",
            "azp": CLIENT,
            "scope": "casework:staff",
            "registry_actor_kind": "human"
        }));
        let marked_source = token(json!({
            "sub": "reviewer-1",
            "aud": "urn:breg:source",
            "azp": CLIENT,
            "scope": "records:read",
            "registry_actor_kind": "human",
            "registry_posture": "development"
        }));
        assert_eq!(
            auth.verify_human_source_pair(&primary, &marked_source, "registry")
                .await
                .unwrap_err(),
            AuthenticationError::DevelopmentAssertion
        );
        let dev = auth.with_peer_policy(PeerPolicy::AcceptDevelopmentPeer);
        dev.verify_human_source_pair(&primary, &marked_source, "registry")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn ordinary_requester_profile_refuses_delegated_token() {
        let mut project = project();
        project.access_profiles.push(AccessProfile {
            id: "requester".into(),
            label: None,
            description: None,
            principal_claim: "sub".into(),
            required_scopes: vec!["casework:requester".into()],
            acts_as: CaseworkActsAs::Requester,
            default: false,
        });
        let verifier = TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec![AUDIENCE.to_owned()],
            vec![Algorithm::HS256],
            vec!["at+jwt".to_owned()],
        )
        .with_scope_claim("scope")
        .with_allowed_clients(vec![CLIENT.to_owned()]);
        let auth = build(&project, verifier, keys());
        let direct = token(json!({
            "client_id": CLIENT,
            "sub": "service-caller",
            "scope": "casework:requester",
            "registry_actor_kind": "service",
        }));
        auth.authenticate(&direct, "requester")
            .await
            .expect("a direct requester token is admitted");
        for (claim, value, expected) in [
            (
                "act",
                json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "may_act",
                json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "cnf",
                json!({"jkt": "thumbprint"}),
                FailedCheck::SenderConstraint,
            ),
        ] {
            let delegated = token(json!({
                "client_id": CLIENT,
                "sub": "service-caller",
                "scope": "casework:requester",
                "registry_actor_kind": "service",
                claim: value,
            }));
            assert_eq!(
                auth.authenticate(&delegated, "requester")
                    .await
                    .unwrap_err(),
                AuthenticationError::Refused(expected),
                "ordinary requester profile must refuse {claim}"
            );
        }
    }
}
