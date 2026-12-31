// SPDX-License-Identifier: Apache-2.0

//! Access: who a verified token is, and what that caller may do to one
//! document.
//!
//! Every decision here is pure. The runtime verifies the token's signature,
//! issuer, audience, lifetime, and client, then hands the verified facts to
//! [`AccessProfiles::resolve`], which names exactly one access profile and
//! one principal or refuses. What the resolved caller may do to a document
//! is then decided against the document's frozen custody and policy, never
//! against raw claims or a request body.

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_yaml::{ExternalId, LocalId};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::custody::DocumentStatus;
use crate::problem::ProblemCode;
use crate::project::{
    AccessProfile, ActorKind, ActsAs, CustodianRule, DocumentPolicy, DocumentsProject, PersonGrants,
};

/// The access profiles of a project, indexed by requester client.
///
/// The project reader already refuses a client listed by two profiles, so a
/// token never has to choose between two authorities.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AccessProfiles {
    profiles: BTreeMap<LocalId, AccessProfile>,
    by_client: BTreeMap<String, LocalId>,
}

impl AccessProfiles {
    #[must_use]
    pub fn new(project: &DocumentsProject) -> Self {
        let mut by_client = BTreeMap::new();
        for (id, profile) in &project.access_profiles {
            for client in profile.requester_clients.as_slice() {
                by_client
                    .entry(client.as_str().to_owned())
                    .or_insert_with(|| id.clone());
            }
        }
        Self {
            profiles: project.access_profiles.clone(),
            by_client,
        }
    }

    fn profile_for(&self, client_id: Option<&str>) -> Option<(&LocalId, &AccessProfile)> {
        let id = self.by_client.get(client_id?)?;
        self.profiles.get_key_value(id)
    }

    /// Resolve verified token facts to exactly one profile and principal.
    pub fn resolve(&self, token: &VerifiedTokenFacts<'_>) -> Result<Caller, AccessRefusal> {
        let (profile_id, profile) = self
            .profile_for(token.client_id)
            .ok_or(AccessRefusal::Profile)?;
        if first_missing_scope(profile, token).is_some() {
            return Err(AccessRefusal::Profile);
        }
        // Every profile names a kind, so an absent claim, or a kind no
        // profile admits, is a profile refusal.
        let kind = match token.actor_kind {
            ActorKindClaim::Absent | ActorKindClaim::Unadmitted => {
                return Err(AccessRefusal::Profile)
            }
            ActorKindClaim::Present(kind) => kind,
        };
        if kind != profile.actor_kind {
            return Err(AccessRefusal::Profile);
        }
        // The principal may be stored as a custodian and rendered back as an
        // external identifier, so one outside that grammar is refused here,
        // before anything is written under it.
        let principal = if profile.principal_claim.as_str() == "sub" {
            token.subject
        } else {
            token
                .claims
                .get(profile.principal_claim.as_str())
                .and_then(Value::as_str)
        }
        .filter(|value| ExternalId::new(*value).is_ok())
        .ok_or(AccessRefusal::Claims)?;
        let issuer = token
            .issuer
            .filter(|issuer| !issuer.is_empty())
            .ok_or(AccessRefusal::Claims)?;
        let client_id = token.client_id.ok_or(AccessRefusal::Profile)?;
        Ok(Caller {
            issuer: issuer.to_owned(),
            subject: principal.to_owned(),
            kind,
            client_id: client_id.to_owned(),
            profile_id: profile_id.clone(),
            role: profile.acts_as,
            institution: profile.institution.clone(),
            sign_in: None,
        })
    }

    /// The first scope the token's client profile requires and the token
    /// does not carry. Both values come from the deployment's configuration,
    /// never from the token, so a refusal log may name them.
    #[must_use]
    pub fn missing_scope(&self, token: &VerifiedTokenFacts<'_>) -> Option<MissingScope<'_>> {
        let (id, profile) = self.profile_for(token.client_id)?;
        first_missing_scope(profile, token).map(|scope| MissingScope {
            profile: id.as_str(),
            scope,
        })
    }
}

/// A scope an access profile requires that a verified token lacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MissingScope<'a> {
    pub profile: &'a str,
    pub scope: &'a str,
}

fn first_missing_scope<'a>(
    profile: &'a AccessProfile,
    token: &VerifiedTokenFacts<'_>,
) -> Option<&'a str> {
    let scopes: BTreeSet<&str> = token.scopes.iter().map(String::as_str).collect();
    profile
        .required_scopes
        .as_slice()
        .iter()
        .map(ExternalId::as_str)
        .find(|scope| !scopes.contains(scope))
}

/// The actor-kind claim as the verified token carries it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActorKindClaim {
    Absent,
    /// A well-formed kind no Document Store profile admits.
    Unadmitted,
    Present(ActorKind),
}

/// The facts of a token whose signature, issuer, audience, lifetime, and
/// client the runtime has already verified.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedTokenFacts<'a> {
    pub issuer: Option<&'a str>,
    pub subject: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub scopes: &'a [String],
    pub actor_kind: ActorKindClaim,
    /// Every claim beyond the registered ones, for a non-`sub` principal.
    pub claims: &'a Map<String, Value>,
}

/// A caller resolved to one access profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Caller {
    pub issuer: String,
    pub subject: String,
    pub kind: ActorKind,
    pub client_id: String,
    pub profile_id: LocalId,
    pub role: ActsAs,
    /// The institution the caller's profile acts for, never a request value.
    pub institution: Option<ExternalId>,
    /// How the person behind the token signed in, when a verified call
    /// context says so.
    pub sign_in: Option<SignIn>,
}

/// The sign-in a verified call context names for a caller that is a person:
/// the issuer they signed in with and their subject there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignIn {
    /// The issuer the person signed in with.
    pub issuer: String,
    /// The person's subject at that issuer.
    pub subject: String,
    /// Whether the person acts for a party in this call.
    pub for_party: bool,
}

impl Caller {
    /// The sign-in issuer a document grant may name to open for this caller:
    /// the one a call context names for this very person, acting for nobody
    /// else. `None` opens no grant that names one.
    #[must_use]
    pub fn sign_in_issuer(&self) -> Option<&str> {
        self.sign_in
            .as_ref()
            .filter(|sign_in| sign_in.subject == self.subject && !sign_in.for_party)
            .map(|sign_in| sign_in.issuer.as_str())
    }

    /// Whether a call context names another sign-in issuer than the caller's
    /// token.
    fn signs_in_elsewhere(&self) -> bool {
        self.sign_in
            .as_ref()
            .is_some_and(|sign_in| sign_in.issuer != self.issuer)
    }

    /// The issuer a person signs in with when it is another one than the
    /// token's. Whatever is kept for a person by the token's issuer and
    /// subject keeps this too, and `None` stands for the token's own issuer.
    #[must_use]
    pub fn other_sign_in_issuer(&self) -> Option<&str> {
        self.sign_in
            .as_ref()
            .filter(|_| self.kind == ActorKind::Human && self.signs_in_elsewhere())
            .map(|sign_in| sign_in.issuer.as_str())
    }

    /// Whether a document may record this caller as its custodian or as the
    /// one who reserved it. A person whose call context names another issuer
    /// than the token may be recorded only when it names this very person.
    #[must_use]
    pub fn may_hold_documents(&self) -> bool {
        self.other_sign_in_issuer().is_none()
            || self
                .sign_in
                .as_ref()
                .is_some_and(|sign_in| sign_in.subject == self.subject)
    }

    /// Whether this caller is the principal a document records.
    #[must_use]
    pub fn is_principal(&self, principal: Principal<'_>) -> bool {
        self.issuer == principal.issuer
            && self.other_sign_in_issuer() == principal.sign_in_issuer
            && self.subject == principal.subject
            && self.kind == principal.kind
            && self.may_hold_documents()
    }

    /// Whether a document grant that names no sign-in issuer may open for
    /// this caller. It is for a person of the token's issuer, so it stays
    /// closed for one whose call context names another issuer than the token.
    #[must_use]
    pub fn opens_grant_without_sign_in_issuer(&self) -> bool {
        !self.signs_in_elsewhere()
    }
}

/// Why a verified token resolved to no profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessRefusal {
    /// No profile authorizes this client, scope set, or actor kind.
    Profile,
    /// The token's identity claims are missing or malformed.
    Claims,
}

impl AccessRefusal {
    #[must_use]
    pub const fn problem(self) -> ProblemCode {
        match self {
            Self::Profile => ProblemCode::ProfileNotAuthorized,
            Self::Claims => ProblemCode::AuthenticationRefused,
        }
    }
}

/// Whom a document is held for: a principal at the caller's issuer, with its
/// actor kind, and the represented principal when custody is held on a
/// person's behalf.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Custody {
    pub issuer: String,
    /// The issuer the custodian signs in with, when the tokens it presents
    /// name another one.
    pub sign_in_issuer: Option<String>,
    pub subject: String,
    pub kind: ActorKind,
    pub represented_principal: Option<String>,
}

/// What a reservation asks about custody.
#[derive(Clone, Copy, Debug)]
pub struct CustodyAsk<'a> {
    /// The custodian subject the body names, if any. A person may leave it
    /// out; a service may not.
    pub subject: Option<&'a str>,
    /// The issuer the body says the custodian signs in with, if any.
    pub sign_in_issuer: Option<&'a str>,
    /// Whether a person may sign in at another issuer than the token's in this
    /// deployment, so a service must say where its custodian does.
    pub sign_in_issuer_required: bool,
    /// The issuing institution the body names, if any. It may only repeat
    /// the caller's profile institution.
    pub issuing_institution: Option<&'a str>,
}

/// Decide the custody a reservation places a document in.
///
/// The caller's profile must be one of the policy's custody profiles, and the
/// caller one that [may hold documents](Caller::may_hold_documents). A
/// human may place a document only in its own custody, which a body that
/// names no custodian gives it; a service must name a subject, and may name
/// any subject at its own issuer, and a subject other than its own is the
/// person the document is held for. Under [`CustodianRule::Institution`]
/// custody stays with the service and that person is recorded only as the
/// represented principal; under [`CustodianRule::Person`]
/// that person is the custodian, and where `sign_in_issuer_required` is set
/// the service must name the issuer they sign in with. A service may name one
/// only there, and a person only their own. A body that
/// names an issuing institution other than the profile's is refused: the
/// institution is the profile's, never the request's.
pub fn place_custody(
    policy: &DocumentPolicy,
    caller: &Caller,
    ask: CustodyAsk<'_>,
) -> Result<Custody, ProblemCode> {
    if !policy.custody_profiles.contains(&caller.profile_id) || !caller.may_hold_documents() {
        return Err(ProblemCode::CustodyNotPermitted);
    }
    if let Some(named) = ask.issuing_institution {
        if caller.institution.as_ref().map(ExternalId::as_str) != Some(named) {
            return Err(ProblemCode::CustodyNotPermitted);
        }
    }
    let subject = match (ask.subject, caller.kind) {
        (Some(named), _) => named,
        (None, ActorKind::Human) => caller.subject.as_str(),
        (None, ActorKind::Service) => return Err(ProblemCode::RequestUnprocessable),
    };
    let own = subject == caller.subject;
    let elsewhere = ask.sign_in_issuer.filter(|issuer| *issuer != caller.issuer);
    match (caller.kind, own, policy.custodian) {
        (ActorKind::Human, true, _)
            if ask.sign_in_issuer.is_some() && elsewhere != caller.other_sign_in_issuer() =>
        {
            return Err(ProblemCode::CustodyNotPermitted)
        }
        (ActorKind::Service, false, CustodianRule::Person)
            if ask.sign_in_issuer.is_none() && ask.sign_in_issuer_required =>
        {
            return Err(ProblemCode::RequestUnprocessable)
        }
        (ActorKind::Service, true, _) | (ActorKind::Service, false, CustodianRule::Institution)
            if ask.sign_in_issuer.is_some() =>
        {
            return Err(ProblemCode::RequestUnprocessable)
        }
        _ => {}
    }
    let represented = (caller.role == ActsAs::Person).then(|| caller.subject.clone());
    match (caller.kind, own) {
        (ActorKind::Human, false) => Err(ProblemCode::CustodyNotPermitted),
        (_, true) => Ok(Custody {
            issuer: caller.issuer.clone(),
            sign_in_issuer: caller.other_sign_in_issuer().map(str::to_owned),
            subject: caller.subject.clone(),
            kind: caller.kind,
            represented_principal: represented,
        }),
        (ActorKind::Service, false) => Ok(match policy.custodian {
            CustodianRule::Institution => Custody {
                issuer: caller.issuer.clone(),
                sign_in_issuer: None,
                subject: caller.subject.clone(),
                kind: caller.kind,
                represented_principal: Some(subject.to_owned()),
            },
            CustodianRule::Person => Custody {
                issuer: caller.issuer.clone(),
                sign_in_issuer: elsewhere.map(str::to_owned),
                subject: subject.to_owned(),
                kind: ActorKind::Human,
                represented_principal: Some(subject.to_owned()),
            },
        }),
    }
}

/// The sign-in issuer a new document grant records for its recipient.
///
/// `None` stands for the token's own issuer, also when the request names that
/// one. Where a person may sign in at another issuer (`required`), a grant to a
/// person must say which. A service does not sign in, so it names none.
pub fn place_grant<'a>(
    recipient_issuer: &str,
    grantee: ActorKind,
    sign_in_issuer: Option<&'a str>,
    required: bool,
) -> Result<Option<&'a str>, ProblemCode> {
    match (grantee, sign_in_issuer) {
        (ActorKind::Service, Some(_)) => Err(ProblemCode::RequestUnprocessable),
        (ActorKind::Human, None) if required => Err(ProblemCode::RequestUnprocessable),
        (_, named) => Ok(named.filter(|issuer| *issuer != recipient_issuer)),
    }
}

impl Custody {
    /// The principal that holds the document.
    #[must_use]
    pub fn custodian(&self) -> Principal<'_> {
        Principal {
            issuer: &self.issuer,
            sign_in_issuer: self.sign_in_issuer.as_deref(),
            subject: &self.subject,
            kind: self.kind,
        }
    }
}

/// A principal as a document records it: the one that holds it, or the one
/// that reserved its version.
#[derive(Clone, Copy, Debug)]
pub struct Principal<'a> {
    pub issuer: &'a str,
    /// The issuer a person signs in with, when the token names another one.
    pub sign_in_issuer: Option<&'a str>,
    pub subject: &'a str,
    pub kind: ActorKind,
}

/// What one caller is to one document.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Standing {
    /// The caller holds the document in custody.
    pub custodian: bool,
    /// The caller reserved the document under a custody profile for another
    /// custodian. It reads metadata and status, but neither grants nor is
    /// released content.
    pub owner: bool,
    /// The caller may issue and revoke document grants.
    pub may_grant: bool,
}

impl Standing {
    /// Whether the caller may know the document exists at all.
    #[must_use]
    pub const fn sees(self) -> bool {
        self.custodian || self.owner
    }

    /// Whether the caller may list the document's grants. Who the custodian
    /// shared with is the custodian's alone; the reserving system, which
    /// sees the document, does not learn it.
    #[must_use]
    pub const fn may_list_grants(self) -> bool {
        self.custodian
    }
}

/// Decide what `caller` is to a document held in `custody` under `policy`,
/// reserved by `reserver`.
#[must_use]
pub fn standing(
    policy: &DocumentPolicy,
    custody: &Custody,
    reserver: Principal<'_>,
    caller: &Caller,
) -> Standing {
    let profile = &caller.profile_id;
    let in_custody = policy.custody_profiles.contains(profile);
    let person = *profile == policy.person_profile;
    let custodian = caller.is_principal(custody.custodian()) && (in_custody || person);
    let owner = caller.is_principal(reserver) && in_custody && !custodian;
    let granting = policy.granting_profiles.contains(profile);
    let person_grants = person && policy.person_grants == PersonGrants::Permitted;
    // Only the holder grants. A reserving system that is not the custodian
    // keeps metadata and status visibility but no grant authority.
    let may_grant = custodian && (granting || person_grants);
    Standing {
        custodian,
        owner,
        may_grant,
    }
}

/// Whether `caller`'s profile may be named the recipient of a grant under
/// `policy`, so a grant's holder must still resolve to a recipient profile
/// at release.
#[must_use]
pub fn is_recipient(policy: &DocumentPolicy, caller: &Caller) -> bool {
    policy.recipient_profiles.contains(&caller.profile_id)
}

/// The expiry, in hours, a grant is issued with: the policy default when
/// none is asked for, otherwise the asked value when it is between one hour
/// and the policy maximum.
pub fn grant_expiry_hours(
    policy: &DocumentPolicy,
    requested: Option<u32>,
) -> Result<u32, ProblemCode> {
    let restrictions = &policy.mandatory_restrictions;
    match requested {
        None => Ok(restrictions.grant_expiry_hours.get()),
        Some(hours) if hours >= 1 && hours <= restrictions.maximum_grant_expiry_hours.get() => {
            Ok(hours)
        }
        Some(_) => Err(ProblemCode::DocumentGrantExpiryOutOfRange),
    }
}

/// An action a caller may take on a document, from a closed vocabulary.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum DocumentAction {
    Download,
    Share,
    RevokeShare,
    ListShares,
    RequestErasure,
}

/// Whether a caller with `standing` may ask for the document's removal from
/// custody. Custody belongs to the custodian, so only the custodian may end
/// it. The removal route and the actions a document offers both ask this.
#[must_use]
pub const fn may_request_erasure(standing: Standing) -> bool {
    standing.custodian
}

/// The actions `standing` allows on a document whose current version has
/// `status`, in vocabulary order. `granted` covers an active grant on that
/// version or a mandate for this document's party and policy.
/// A document whose removal was requested offers nothing but its share
/// history because every grant on it is revoked.
#[must_use]
pub fn allowed_actions(
    standing: Standing,
    status: DocumentStatus,
    granted: bool,
) -> Vec<DocumentAction> {
    if status.is_erasing() {
        return if standing.may_list_grants() {
            vec![DocumentAction::ListShares]
        } else {
            Vec::new()
        };
    }
    let ready = status.is_releasable();
    let mut actions = Vec::new();
    if ready && (standing.custodian || granted) {
        actions.push(DocumentAction::Download);
    }
    if standing.may_grant && ready {
        actions.push(DocumentAction::Share);
    }
    if standing.may_grant {
        actions.push(DocumentAction::RevokeShare);
    }
    if standing.may_list_grants() {
        actions.push(DocumentAction::ListShares);
    }
    if may_request_erasure(standing) {
        actions.push(DocumentAction::RequestErasure);
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    const STARTER: &str =
        include_str!("../../../products/documents/examples/starter/documents.yaml");
    const ISSUER: &str = "https://identity.example.test/realms/registry";

    fn project() -> DocumentsProject {
        DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .unwrap_or_else(|report| panic!("the starter project is refused: {report:?}"))
            .value
    }

    fn policy(id: &str) -> DocumentPolicy {
        project()
            .document_policies
            .into_iter()
            .find(|(key, _)| key.as_str() == id)
            .map(|(_, policy)| policy)
            .unwrap()
    }

    fn facts<'a>(
        client: &'a str,
        subject: &'a str,
        scopes: &'a [String],
        kind: ActorKindClaim,
        claims: &'a Map<String, Value>,
    ) -> VerifiedTokenFacts<'a> {
        VerifiedTokenFacts {
            issuer: Some(ISSUER),
            subject: Some(subject),
            client_id: Some(client),
            scopes,
            actor_kind: kind,
            claims,
        }
    }

    fn caller(client: &str, subject: &str, scope: &str, kind: ActorKind) -> Caller {
        let claims = Map::new();
        let scopes = vec![scope.to_owned()];
        AccessProfiles::new(&project())
            .resolve(&facts(
                client,
                subject,
                &scopes,
                ActorKindClaim::Present(kind),
                &claims,
            ))
            .unwrap()
    }

    fn app() -> Caller {
        caller(
            "civil-registry-app",
            "registry-app",
            "documents:custody",
            ActorKind::Service,
        )
    }

    fn citizen(subject: &str) -> Caller {
        caller("citizen-portal", subject, "documents:own", ActorKind::Human)
    }

    fn reader(subject: &str) -> Caller {
        caller(
            "partner-portal",
            subject,
            "documents:read",
            ActorKind::Human,
        )
    }

    fn ask(subject: &str) -> CustodyAsk<'_> {
        CustodyAsk {
            subject: Some(subject),
            sign_in_issuer: None,
            sign_in_issuer_required: false,
            issuing_institution: None,
        }
    }

    fn unnamed() -> CustodyAsk<'static> {
        CustodyAsk {
            subject: None,
            sign_in_issuer: None,
            sign_in_issuer_required: false,
            issuing_institution: None,
        }
    }

    #[test]
    fn a_verified_token_resolves_to_its_client_profile_and_institution() {
        let resolved = app();
        assert_eq!(resolved.profile_id.as_str(), "custodian-app");
        assert_eq!(resolved.role, ActsAs::Custodian);
        assert_eq!(resolved.subject, "registry-app");
        assert_eq!(resolved.issuer, ISSUER);
        assert_eq!(
            resolved.institution.as_ref().map(ExternalId::as_str),
            Some("civil-registry")
        );
        assert_eq!(citizen("citizen-1").institution, None);
    }

    const PROVIDER: &str = "https://provider.example.test";

    fn signed_in(caller: Caller, issuer: &str) -> Caller {
        let sign_in = SignIn {
            issuer: issuer.to_owned(),
            subject: caller.subject.clone(),
            for_party: false,
        };
        Caller {
            sign_in: Some(sign_in),
            ..caller
        }
    }

    #[test]
    fn a_grant_with_a_sign_in_issuer_opens_only_for_the_person_the_context_names() {
        let reader = reader("reader-1");
        assert_eq!(reader.sign_in_issuer(), None);
        let named = signed_in(reader, PROVIDER);
        assert_eq!(named.sign_in_issuer(), Some(PROVIDER));
        let sign_in = named.sign_in.clone().unwrap();
        for other in [
            SignIn {
                subject: "reader-2".to_owned(),
                ..sign_in.clone()
            },
            SignIn {
                for_party: true,
                ..sign_in
            },
        ] {
            let caller = Caller {
                sign_in: Some(other),
                ..named.clone()
            };
            assert_eq!(caller.sign_in_issuer(), None);
        }
    }

    #[test]
    fn a_grant_without_a_sign_in_issuer_stays_closed_for_an_outside_sign_in() {
        assert!(reader("reader-1").opens_grant_without_sign_in_issuer());
        assert!(signed_in(reader("reader-1"), ISSUER).opens_grant_without_sign_in_issuer());
        let mut outside = signed_in(reader("reader-1"), PROVIDER);
        assert!(!outside.opens_grant_without_sign_in_issuer());
        // Whoever the context names, another issuer keeps the grant closed.
        outside.sign_in.as_mut().unwrap().subject = "reader-2".to_owned();
        assert!(!outside.opens_grant_without_sign_in_issuer());
    }

    #[test]
    fn a_token_outside_its_profile_is_refused_as_a_profile_refusal() {
        let profiles = AccessProfiles::new(&project());
        let claims = Map::new();
        let custody = vec!["documents:custody".to_owned()];
        let none: Vec<String> = Vec::new();
        let present = ActorKindClaim::Present(ActorKind::Service);
        for refused in [
            facts("unknown-client", "s", &custody, present, &claims),
            facts("civil-registry-app", "s", &none, present, &claims),
            facts(
                "civil-registry-app",
                "s",
                &custody,
                ActorKindClaim::Present(ActorKind::Human),
                &claims,
            ),
            facts(
                "civil-registry-app",
                "s",
                &custody,
                ActorKindClaim::Absent,
                &claims,
            ),
            facts(
                "civil-registry-app",
                "s",
                &custody,
                ActorKindClaim::Unadmitted,
                &claims,
            ),
        ] {
            assert_eq!(profiles.resolve(&refused), Err(AccessRefusal::Profile));
        }
        let missing = profiles
            .missing_scope(&facts("civil-registry-app", "s", &none, present, &claims))
            .unwrap();
        assert_eq!(missing.scope, "documents:custody");
        assert_eq!(missing.profile, "custodian-app");
    }

    #[test]
    fn unusable_identity_claims_are_refused_as_claims() {
        let profiles = AccessProfiles::new(&project());
        let claims = Map::new();
        let custody = vec!["documents:custody".to_owned()];
        let present = ActorKindClaim::Present(ActorKind::Service);
        let empty_subject = facts("civil-registry-app", "", &custody, present, &claims);
        assert_eq!(profiles.resolve(&empty_subject), Err(AccessRefusal::Claims));
        let mut no_issuer = facts("civil-registry-app", "s", &custody, present, &claims);
        no_issuer.issuer = None;
        assert_eq!(profiles.resolve(&no_issuer), Err(AccessRefusal::Claims));
        assert_eq!(AccessRefusal::Claims.problem().http_status(), 401);
        assert_eq!(AccessRefusal::Profile.problem().http_status(), 403);
    }

    #[test]
    fn a_principal_the_store_could_not_render_is_refused_as_claims() {
        let profiles = AccessProfiles::new(&project());
        let claims = Map::new();
        let custody = vec!["documents:custody".to_owned()];
        let present = ActorKindClaim::Present(ActorKind::Service);
        let longest = "s".repeat(registry_platform_yaml::MAXIMUM_EXTERNAL_ID_CHARS);
        let resolved = profiles
            .resolve(&facts(
                "civil-registry-app",
                &longest,
                &custody,
                present,
                &claims,
            ))
            .unwrap();
        assert!(ExternalId::new(resolved.subject).is_ok());
        let too_long = format!("{longest}s");
        for refused in [too_long.as_str(), "registry\napp", "registry\u{7f}app"] {
            assert_eq!(
                profiles.resolve(&facts(
                    "civil-registry-app",
                    refused,
                    &custody,
                    present,
                    &claims,
                )),
                Err(AccessRefusal::Claims),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_service_may_name_any_custodian_and_holds_for_a_person() {
        let policy = policy("citizen-delivery");
        let custody = place_custody(&policy, &app(), ask("citizen-1")).unwrap();
        assert_eq!(custody.subject, "citizen-1");
        assert_eq!(custody.kind, ActorKind::Human);
        assert_eq!(custody.represented_principal.as_deref(), Some("citizen-1"));
        let own = place_custody(
            &self::policy("institutional-custody"),
            &app(),
            ask("registry-app"),
        )
        .unwrap();
        assert_eq!(own.kind, ActorKind::Service);
        assert_eq!(own.represented_principal, None);
    }

    #[test]
    fn under_institutional_custody_the_reserving_system_stays_the_custodian() {
        let policy = policy("institutional-custody");
        let custody = place_custody(&policy, &app(), ask("citizen-1")).unwrap();
        assert_eq!(custody.subject, "registry-app");
        assert_eq!(custody.kind, ActorKind::Service);
        assert_eq!(custody.represented_principal.as_deref(), Some("citizen-1"));
        let named = standing(&policy, &custody, BY_APP, &citizen("citizen-1"));
        assert!(!named.sees() && !named.may_grant);
        let institution = standing(&policy, &custody, BY_APP, &app());
        assert!(institution.custodian && institution.may_grant && !institution.owner);
    }

    #[test]
    fn the_same_subject_at_another_issuer_is_another_principal() {
        let policy = policy("citizen-delivery");
        let custody = place_custody(&policy, &app(), ask("citizen-1")).unwrap();
        assert_eq!(custody.issuer, ISSUER);
        let held = standing(&policy, &custody, BY_APP, &citizen("citizen-1"));
        assert!(held.custodian && held.may_grant);
        let mut elsewhere = citizen("citizen-1");
        elsewhere.issuer = "https://other.example.test".to_owned();
        let stranger = standing(&policy, &custody, BY_APP, &elsewhere);
        assert!(!stranger.sees() && !stranger.may_grant);
        let mut service = app();
        service.issuer = "https://other.example.test".to_owned();
        let reserving = standing(&policy, &custody, BY_APP, &service);
        assert!(!reserving.sees());
    }

    #[test]
    fn a_human_may_place_a_document_only_in_its_own_custody() {
        let policy = policy("named-share");
        let own = place_custody(&policy, &citizen("citizen-1"), ask("citizen-1")).unwrap();
        assert_eq!(own.kind, ActorKind::Human);
        assert_eq!(own.represented_principal.as_deref(), Some("citizen-1"));
        assert_eq!(
            place_custody(&policy, &citizen("citizen-1"), ask("citizen-2")),
            Err(ProblemCode::CustodyNotPermitted)
        );
    }

    #[test]
    fn a_human_naming_no_custodian_places_the_document_in_its_own_custody() {
        let policy = policy("named-share");
        let omitted = place_custody(&policy, &citizen("citizen-1"), unnamed()).unwrap();
        let named = place_custody(&policy, &citizen("citizen-1"), ask("citizen-1")).unwrap();
        assert_eq!(omitted, named);
        assert_eq!(omitted.subject, "citizen-1");
        assert_eq!(omitted.kind, ActorKind::Human);
        assert_eq!(omitted.issuer, ISSUER);
        assert_eq!(omitted.represented_principal.as_deref(), Some("citizen-1"));
    }

    #[test]
    fn a_service_must_name_whom_it_places_a_document_for() {
        for rule in ["citizen-delivery", "institutional-custody"] {
            assert_eq!(
                place_custody(&policy(rule), &app(), unnamed()),
                Err(ProblemCode::RequestUnprocessable),
                "{rule}"
            );
        }
    }

    #[test]
    fn a_human_outside_the_custody_profiles_is_refused_without_a_named_custodian() {
        assert_eq!(
            place_custody(
                &policy("citizen-delivery"),
                &citizen("citizen-1"),
                unnamed()
            ),
            Err(ProblemCode::CustodyNotPermitted)
        );
    }

    #[test]
    fn a_profile_outside_the_custody_profiles_is_refused() {
        assert_eq!(
            place_custody(
                &policy("citizen-delivery"),
                &citizen("citizen-1"),
                ask("citizen-1")
            ),
            Err(ProblemCode::CustodyNotPermitted)
        );
        assert_eq!(
            place_custody(&policy("named-share"), &reader("reader-1"), ask("reader-1")),
            Err(ProblemCode::CustodyNotPermitted)
        );
    }

    #[test]
    fn the_issuing_institution_is_the_profile_s_never_the_body_s() {
        let policy = policy("citizen-delivery");
        let same = CustodyAsk {
            subject: Some("citizen-1"),
            sign_in_issuer: None,
            sign_in_issuer_required: false,
            issuing_institution: Some("civil-registry"),
        };
        assert!(place_custody(&policy, &app(), same).is_ok());
        let other = CustodyAsk {
            subject: Some("citizen-1"),
            sign_in_issuer: None,
            sign_in_issuer_required: false,
            issuing_institution: Some("someone-else"),
        };
        assert_eq!(
            place_custody(&policy, &app(), other),
            Err(ProblemCode::CustodyNotPermitted)
        );
        let named_by_a_profile_without_one = CustodyAsk {
            subject: Some("citizen-1"),
            sign_in_issuer: None,
            sign_in_issuer_required: false,
            issuing_institution: Some("civil-registry"),
        };
        assert_eq!(
            place_custody(
                &self::policy("named-share"),
                &citizen("citizen-1"),
                named_by_a_profile_without_one
            ),
            Err(ProblemCode::CustodyNotPermitted)
        );
    }

    fn held_for(subject: &str) -> Custody {
        Custody {
            issuer: ISSUER.to_owned(),
            sign_in_issuer: None,
            subject: subject.to_owned(),
            kind: ActorKind::Human,
            represented_principal: Some(subject.to_owned()),
        }
    }

    const BY_APP: Principal<'static> = Principal {
        issuer: ISSUER,
        sign_in_issuer: None,
        subject: "registry-app",
        kind: ActorKind::Service,
    };

    #[test]
    fn the_custodian_matches_issuer_subject_and_kind() {
        let policy = policy("citizen-delivery");
        let custody = held_for("citizen-1");
        assert!(standing(&policy, &custody, BY_APP, &citizen("citizen-1")).custodian);
        assert!(!standing(&policy, &custody, BY_APP, &citizen("citizen-2")).sees());
        let mut elsewhere = citizen("citizen-1");
        elsewhere.issuer = "https://other.example.test".to_owned();
        assert!(!standing(&policy, &custody, BY_APP, &elsewhere).sees());
        // A service whose subject happens to equal the person's is not them.
        let impostor = caller(
            "civil-registry-app",
            "citizen-1",
            "documents:custody",
            ActorKind::Service,
        );
        let standing = standing(&policy, &custody, BY_APP, &impostor);
        assert!(!standing.custodian);
    }

    #[test]
    fn a_person_who_signs_in_at_another_issuer_holds_only_what_names_it() {
        let policy = policy("named-share");
        let place = |caller: &Caller| place_custody(&policy, caller, unnamed());
        let here = signed_in(citizen("citizen-1"), ISSUER);
        let outside = signed_in(citizen("citizen-1"), PROVIDER);
        let elsewhere = signed_in(citizen("citizen-1"), "https://other.example.test");
        let of_here = place(&here).unwrap();
        assert_eq!(of_here, held_for("citizen-1"));
        assert_eq!(of_here, place(&citizen("citizen-1")).unwrap());
        let of_outside = place(&outside).unwrap();
        assert_eq!(of_outside.sign_in_issuer.as_deref(), Some(PROVIDER));

        let stand = |custody: &Custody, caller: &Caller| {
            // The one who placed a document for somebody else is its owner.
            let for_another = held_for("citizen-2");
            let held = standing(&policy, custody, custody.custodian(), caller);
            let owned = standing(&policy, &for_another, custody.custodian(), caller);
            assert_eq!(held.custodian, owned.owner);
            assert_eq!(held.sees(), held.custodian);
            held.custodian
        };
        for (custody, holder) in [(&of_here, &here), (&of_outside, &outside)] {
            for caller in [&here, &outside, &elsewhere] {
                assert_eq!(stand(custody, caller), caller == holder);
            }
        }
        // Without a context the caller counts as a person of its token's issuer.
        assert!(stand(&of_here, &citizen("citizen-1")));
        assert!(!stand(&of_outside, &citizen("citizen-1")));
    }

    #[test]
    fn a_service_says_where_the_person_it_places_a_document_for_signs_in() {
        let person = policy("citizen-delivery");
        let named = |issuer: Option<&'static str>| CustodyAsk {
            sign_in_issuer: issuer,
            sign_in_issuer_required: true,
            ..ask("citizen-1")
        };
        assert_eq!(
            place_custody(&person, &app(), named(None)),
            Err(ProblemCode::RequestUnprocessable)
        );
        assert_eq!(
            place_custody(&person, &app(), named(Some(ISSUER))),
            Ok(held_for("citizen-1"))
        );
        let outside = place_custody(&person, &app(), named(Some(PROVIDER))).unwrap();
        assert_eq!(outside.sign_in_issuer.as_deref(), Some(PROVIDER));
        assert_eq!(outside.kind, ActorKind::Human);

        // The institution keeps custody here and for its own documents, so
        // nothing would record a named issuer.
        let institution = policy("institutional-custody");
        assert!(place_custody(&institution, &app(), named(None)).is_ok());
        let own = CustodyAsk {
            subject: Some("registry-app"),
            ..named(Some(PROVIDER))
        };
        for (policy, ask) in [(&institution, named(Some(PROVIDER))), (&person, own)] {
            assert_eq!(
                place_custody(policy, &app(), ask),
                Err(ProblemCode::RequestUnprocessable)
            );
        }
    }

    #[test]
    fn a_grant_records_the_sign_in_provider_relative_to_the_recipients_token() {
        let issue = |provider| place_grant(PROVIDER, ActorKind::Human, Some(provider), true);
        assert_eq!(issue(ISSUER), Ok(Some(ISSUER)));
        assert_eq!(issue(PROVIDER), Ok(None));
    }

    #[test]
    fn a_grant_says_where_the_person_it_is_for_signs_in() {
        let refused = Err(ProblemCode::RequestUnprocessable);
        for giver in [app(), citizen("citizen-1")] {
            for (required, unnamed) in [(true, refused), (false, Ok(None))] {
                let place = |kind, issuer| place_grant(&giver.issuer, kind, issuer, required);
                assert_eq!(place(ActorKind::Human, None), unnamed);
                // The token's own issuer is the one that `None` stands for.
                assert_eq!(place(ActorKind::Human, Some(ISSUER)), Ok(None));
                assert_eq!(place(ActorKind::Human, Some(PROVIDER)), Ok(Some(PROVIDER)));
                assert_eq!(place(ActorKind::Service, None), Ok(None));
                assert_eq!(place(ActorKind::Service, Some(ISSUER)), refused);
            }
        }
    }

    #[test]
    fn a_person_names_no_other_sign_in_issuer_than_their_own() {
        let policy = policy("named-share");
        let ask = |issuer: Option<&'static str>| CustodyAsk {
            sign_in_issuer: issuer,
            sign_in_issuer_required: true,
            ..ask("citizen-1")
        };
        let here = citizen("citizen-1");
        let outside = signed_in(citizen("citizen-1"), PROVIDER);
        for (caller, own, other) in [(&here, ISSUER, PROVIDER), (&outside, PROVIDER, ISSUER)] {
            assert_eq!(
                place_custody(&policy, caller, ask(Some(own))),
                place_custody(&policy, caller, ask(None))
            );
            assert!(place_custody(&policy, caller, ask(None)).is_ok());
            assert_eq!(
                place_custody(&policy, caller, ask(Some(other))),
                Err(ProblemCode::CustodyNotPermitted)
            );
        }
    }

    #[test]
    fn a_context_of_another_subject_at_another_issuer_gives_no_custody() {
        let policy = policy("named-share");
        let mut unclear = signed_in(citizen("citizen-1"), PROVIDER);
        unclear.sign_in.as_mut().unwrap().subject = "citizen-2".to_owned();
        assert_eq!(
            place_custody(&policy, &unclear, unnamed()),
            Err(ProblemCode::CustodyNotPermitted)
        );
        let named = Custody {
            sign_in_issuer: Some(PROVIDER.to_owned()),
            ..held_for("citizen-1")
        };
        for custody in [held_for("citizen-1"), named] {
            assert_eq!(
                standing(&policy, &custody, custody.custodian(), &unclear),
                Standing::default()
            );
        }
        // The person a service works for changes nothing about the service.
        let service = signed_in(app(), PROVIDER);
        let placed = place_custody(&policy, &service, ask("citizen-1")).unwrap();
        assert_eq!(placed, held_for("citizen-1"));
        assert!(standing(&policy, &placed, BY_APP, &service).owner);
    }

    #[test]
    fn the_owner_matches_the_reserver_s_kind_as_well_as_its_subject() {
        let policy = policy("named-share");
        // A person whose subject happens to equal the reserving service's.
        let lookalike = citizen("registry-app");
        let standing = standing(&policy, &held_for("citizen-2"), BY_APP, &lookalike);
        assert!(!standing.owner && !standing.sees());
    }

    #[test]
    fn the_reserving_system_sees_a_delivered_document_but_may_neither_grant_nor_read_it() {
        let policy = policy("citizen-delivery");
        let owner = standing(&policy, &held_for("citizen-1"), BY_APP, &app());
        assert!(owner.owner && owner.sees() && !owner.custodian && !owner.may_grant);
        assert_eq!(
            allowed_actions(owner, DocumentStatus::Ready, false),
            Vec::<DocumentAction>::new()
        );
        assert!(!owner.may_list_grants());
    }

    #[test]
    fn the_reserving_system_never_grants_even_when_the_policy_lists_its_profile() {
        let mut policy = policy("citizen-delivery");
        policy.granting_profiles =
            registry_platform_yaml::UniqueList::new(vec![LocalId::new("custodian-app").unwrap()])
                .unwrap();
        let owner = standing(&policy, &held_for("citizen-1"), BY_APP, &app());
        assert!(owner.owner && !owner.may_grant);
    }

    #[test]
    fn under_citizen_delivery_the_citizen_holds_the_document_and_issues_grants() {
        let policy = policy("citizen-delivery");
        let custodian = standing(
            &policy,
            &held_for("citizen-1"),
            BY_APP,
            &citizen("citizen-1"),
        );
        assert!(custodian.custodian && !custodian.owner && custodian.may_grant);
        assert_eq!(
            allowed_actions(custodian, DocumentStatus::Ready, false),
            vec![
                DocumentAction::Download,
                DocumentAction::Share,
                DocumentAction::RevokeShare,
                DocumentAction::ListShares,
                DocumentAction::RequestErasure
            ]
        );
    }

    #[test]
    fn a_represented_principal_grants_only_where_the_policy_permits() {
        let citizen = citizen("citizen-1");
        let mut refusing = policy("citizen-delivery");
        refusing.person_grants = PersonGrants::Refused;
        let refused = standing(&refusing, &held_for("citizen-1"), BY_APP, &citizen);
        assert!(refused.custodian && !refused.may_grant);
        assert_eq!(
            allowed_actions(refused, DocumentStatus::Ready, false),
            vec![
                DocumentAction::Download,
                DocumentAction::ListShares,
                DocumentAction::RequestErasure
            ]
        );
        let permitted = standing(
            &policy("named-share"),
            &held_for("citizen-1"),
            BY_APP,
            &citizen,
        );
        assert!(permitted.custodian && permitted.may_grant);
    }

    #[test]
    fn nothing_is_downloadable_or_shareable_before_the_version_is_ready() {
        let custodian = Standing {
            custodian: true,
            owner: false,
            may_grant: true,
        };
        for status in [
            DocumentStatus::AwaitingContent,
            DocumentStatus::Pending,
            DocumentStatus::Suspended,
            DocumentStatus::Rejected,
        ] {
            assert_eq!(
                allowed_actions(custodian, status, true),
                vec![
                    DocumentAction::RevokeShare,
                    DocumentAction::ListShares,
                    DocumentAction::RequestErasure
                ]
            );
        }
        assert_eq!(
            allowed_actions(Standing::default(), DocumentStatus::Ready, true),
            vec![DocumentAction::Download]
        );
    }

    #[test]
    fn only_the_custodian_may_request_erasure_and_an_erasing_document_offers_its_shares_only() {
        let custodian = Standing {
            custodian: true,
            owner: false,
            may_grant: true,
        };
        let owner = Standing {
            custodian: false,
            owner: true,
            may_grant: true,
        };
        assert!(may_request_erasure(custodian));
        assert!(!may_request_erasure(owner));
        assert!(!may_request_erasure(Standing::default()));
        assert!(allowed_actions(custodian, DocumentStatus::Ready, false)
            .contains(&DocumentAction::RequestErasure));
        assert!(!allowed_actions(owner, DocumentStatus::Ready, false)
            .contains(&DocumentAction::RequestErasure));
        for status in [DocumentStatus::ErasurePending, DocumentStatus::Erased] {
            assert_eq!(
                allowed_actions(custodian, status, true),
                vec![DocumentAction::ListShares]
            );
            assert_eq!(allowed_actions(owner, status, true), Vec::new());
            assert_eq!(
                allowed_actions(Standing::default(), status, true),
                Vec::new()
            );
        }
        assert_eq!(
            serde_json::to_value(DocumentAction::RequestErasure).unwrap(),
            "request-erasure"
        );
    }

    #[test]
    fn a_grant_expiry_is_the_default_or_within_the_maximum() {
        let policy = policy("named-share");
        assert_eq!(grant_expiry_hours(&policy, None), Ok(24));
        assert_eq!(grant_expiry_hours(&policy, Some(1)), Ok(1));
        assert_eq!(grant_expiry_hours(&policy, Some(168)), Ok(168));
        for refused in [0, 169, u32::MAX] {
            assert_eq!(
                grant_expiry_hours(&policy, Some(refused)),
                Err(ProblemCode::DocumentGrantExpiryOutOfRange)
            );
        }
    }

    #[test]
    fn an_operator_resolves_to_its_profile_and_has_no_standing_on_any_document() {
        let operator = caller(
            "operations-console",
            "operator-1",
            "documents:operate",
            ActorKind::Human,
        );
        assert_eq!(operator.profile_id.as_str(), "operations");
        assert_eq!(operator.role, ActsAs::Operator);
        assert_eq!(operator.institution, None);
        for id in ["citizen-delivery", "institutional-custody", "named-share"] {
            let policy = policy(id);
            assert_eq!(
                place_custody(&policy, &operator, ask("operator-1")),
                Err(ProblemCode::CustodyNotPermitted),
                "{id}"
            );
            let own = Custody {
                issuer: ISSUER.to_owned(),
                sign_in_issuer: None,
                subject: "operator-1".to_owned(),
                kind: ActorKind::Human,
                represented_principal: None,
            };
            let reserver = Principal {
                issuer: ISSUER,
                sign_in_issuer: None,
                subject: "operator-1",
                kind: ActorKind::Human,
            };
            assert_eq!(
                standing(&policy, &own, reserver, &operator),
                Standing::default(),
                "{id}"
            );
            assert!(!is_recipient(&policy, &operator), "{id}");
        }
    }

    #[test]
    fn only_recipient_profiles_may_hold_a_grant() {
        let policy = policy("citizen-delivery");
        assert!(is_recipient(&policy, &reader("reader-1")));
        assert!(!is_recipient(&policy, &citizen("citizen-1")));
        assert!(!is_recipient(&policy, &app()));
    }
}
