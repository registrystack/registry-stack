// SPDX-License-Identifier: Apache-2.0
//! A set of issuers a resource server accepts tokens from.
//!
//! Each entry has its own verifier, keys, audience and rules. A token is
//! matched to one entry by its exact `iss` and verified only by that entry, so
//! a token that names one issuer and is signed with another's key fails at the
//! named entry.

use std::collections::BTreeMap;
use std::sync::Arc;

use jsonwebtoken::decode_header;
use registry_platform_authcommon::FailedCheck;
use reqwest::Url;

use crate::caller_kind::{caller_kind, refuse_identity_only, CallerKind, CallerKindError};
use crate::{
    issuer_claim, untrusted_payload, ActorKind, ClaimNames, DeclaredKinds, OidcError, PeerPolicy,
    TokenVerifier, VerifiedToken,
};

/// One issuer of an [`IssuerSet`].
#[derive(Clone, Debug)]
pub struct IssuerEntry {
    /// The issuer id the operator gave the entry.
    pub id: Arc<str>,
    verifier: TokenVerifier,
    declared: DeclaredKinds,
}

impl IssuerEntry {
    #[must_use]
    pub fn new(id: impl Into<Arc<str>>, verifier: TokenVerifier, declared: DeclaredKinds) -> Self {
        Self {
            id: id.into(),
            verifier,
            declared,
        }
    }

    /// The verifier of this entry.
    #[must_use]
    pub fn verifier(&self) -> &TokenVerifier {
        &self.verifier
    }

    /// The operator-declared actor kinds for this entry.
    #[must_use]
    pub const fn declared_kinds(&self) -> &DeclaredKinds {
        &self.declared
    }
}

/// Why a set could not be built.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IssuerSetError {
    #[error("an issuer set needs at least one entry")]
    Empty,
    /// Two entries name one issuer. `first` and `second` are the entry ids.
    #[error("two issuer entries name one issuer")]
    DuplicateIss { first: String, second: String },
    /// The claim names the set reads the actor kind with are invalid.
    #[error("contextual authorization claim names are invalid")]
    InvalidClaimNames,
}

/// The issuers a resource server accepts tokens from.
#[derive(Clone, Debug)]
pub struct IssuerSet {
    entries: Vec<IssuerEntry>,
    by_iss: BTreeMap<String, usize>,
    names: ClaimNames,
    peer_policy: Option<PeerPolicy>,
}

/// Why [`IssuerSet::verify`] refused a token.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct CallerRefusal {
    /// The refusal. Its [`OidcError::failed_check`] is the check to count and
    /// log.
    pub error: OidcError,
    /// The sentence for the operator's log line that names the setting or
    /// claim involved, from [`OidcError::remedy`]. It names keys, never values, and
    /// never enters a response body.
    pub remedy: Option<&'static str>,
}

impl CallerRefusal {
    fn new(error: OidcError, entry: Option<&IssuerEntry>) -> Self {
        let admits_jwt = entry.is_some_and(|entry| entry.verifier.admits_jwt_type());
        let remedy = error.remedy(admits_jwt);
        Self { error, remedy }
    }

    /// The check that refused the token.
    #[must_use]
    pub fn failed_check(&self) -> FailedCheck {
        self.error.failed_check()
    }
}

/// A token verified by one entry of an [`IssuerSet`].
#[derive(Clone, Debug)]
pub struct VerifiedCaller {
    /// The id of the entry that verified the token.
    pub issuer_id: Arc<str>,
    pub token: VerifiedToken,
    pub kind: CallerKind,
}

impl IssuerSet {
    /// Build the set. `names` are the claim names the actor kind is read
    /// with, checked here once. Two entries that name one issuer are refused,
    /// comparing the issuer as a parsed URL.
    pub fn new(entries: Vec<IssuerEntry>, names: ClaimNames) -> Result<Self, IssuerSetError> {
        if entries.is_empty() {
            return Err(IssuerSetError::Empty);
        }
        names
            .validate()
            .map_err(|_| IssuerSetError::InvalidClaimNames)?;
        let mut by_iss = BTreeMap::new();
        let mut normalized: BTreeMap<String, usize> = BTreeMap::new();
        for (entry, index) in entries.iter().zip(0_usize..) {
            let issuer = entry.verifier.issuer();
            let key = Url::parse(issuer)
                .map(String::from)
                .unwrap_or_else(|_| issuer.to_owned());
            if let Some(first) = normalized.insert(key, index) {
                return Err(IssuerSetError::DuplicateIss {
                    first: entries[first].id.to_string(),
                    second: entry.id.to_string(),
                });
            }
            by_iss.insert(issuer.to_owned(), index);
        }
        Ok(Self {
            entries,
            by_iss,
            names,
            peer_policy: None,
        })
    }

    /// Enforce `peer_policy` against the development posture mark on every
    /// verified token, from every entry and on delegated tokens alike. A set
    /// that does not call this method does not inspect the posture claim.
    #[must_use]
    pub fn with_peer_policy(mut self, peer_policy: PeerPolicy) -> Self {
        self.peer_policy = Some(peer_policy);
        self
    }

    /// The peer policy configured on this set, if the caller opted in.
    #[must_use]
    pub const fn peer_policy(&self) -> Option<PeerPolicy> {
        self.peer_policy
    }

    /// The entries, in the order they were given.
    pub fn entries(&self) -> impl Iterator<Item = &IssuerEntry> {
        self.entries.iter()
    }

    /// Verify `token` with the entry its `iss` names, refuse any delegated
    /// token (`act` or `may_act`), settle the caller kind, and refuse an
    /// identity-only token.
    ///
    /// A credential that is not three dot-separated segments with a readable
    /// header and a JSON object payload is [`OidcError::MalformedToken`]. An
    /// `iss` no entry names is [`OidcError::IssuerNotConfigured`], refused
    /// before any key is fetched. A token carrying `cnf` is
    /// [`OidcError::SenderConstrained`] on every path, because no product
    /// checks a proof of possession. A token carrying `act` or `may_act` is
    /// [`OidcError::DelegationNotAccepted`]. A kind claim that contradicts the
    /// declared kind is [`OidcError::ActorKindConflict`], and one that cannot
    /// be read is [`OidcError::ActorKindMalformed`]. Only `iss` is read before
    /// verification, so a wrongly typed claim elsewhere is refused by the
    /// entry's own checks.
    pub async fn verify(&self, token: &str) -> Result<VerifiedCaller, CallerRefusal> {
        self.verify_settling(token, None).await
    }

    /// [`Self::verify`] for a product that declares delegation, admitting a
    /// verified token carrying a single non-nested `act` claim only when
    /// `delegated` accepts it. A token carrying `cnf` is always
    /// [`OidcError::SenderConstrained`] before `delegated` is asked. A token
    /// carrying `may_act` or a nested `act` is always
    /// [`OidcError::DelegationNotAccepted`], and a token carrying `act` that
    /// `delegated` rejects is also [`OidcError::DelegationNotAccepted`].
    /// An accepted delegated token is an agent acting for a person: it is
    /// [`CallerKind::Declared`] [`ActorKind::Agent`] whatever kind it claims
    /// or its entry declares, because a token exchange copies the person's
    /// claims into it, and it is not identity only. Its kind claim must still
    /// be readable. `delegated` sees only a token its entry verified that
    /// carries a single non-nested `act` claim, and every token without `act`
    /// or `may_act` is settled as [`Self::verify`] settles it.
    pub async fn verify_with_delegation(
        &self,
        token: &str,
        delegated: &(dyn Fn(&VerifiedToken) -> bool + Sync),
    ) -> Result<VerifiedCaller, CallerRefusal> {
        self.verify_settling(token, Some(delegated)).await
    }

    async fn verify_settling(
        &self,
        token: &str,
        delegated: Option<&(dyn Fn(&VerifiedToken) -> bool + Sync)>,
    ) -> Result<VerifiedCaller, CallerRefusal> {
        let issuer = untrusted_issuer(token).map_err(|error| CallerRefusal::new(error, None))?;
        let entry = issuer
            .and_then(|issuer| self.by_iss.get(&issuer))
            .map(|index| &self.entries[*index])
            .ok_or_else(|| CallerRefusal::new(OidcError::IssuerNotConfigured, None))?;
        let refused = |error| CallerRefusal::new(error, Some(entry));
        // The plain path goes through the verifier's public methods, which
        // refuse `cnf`, `act` and `may_act` themselves. Only the delegating
        // path reads an unchecked token, and it refuses `cnf` before any
        // delegation decision.
        let verified = match (delegated, self.peer_policy) {
            (None, None) => entry.verifier.verify(token).await,
            (None, Some(peer_policy)) => {
                entry
                    .verifier
                    .verify_with_peer_policy(token, peer_policy)
                    .await
            }
            (Some(_), peer_policy) => entry
                .verifier
                .verify_access_token_for_delegation(token, peer_policy)
                .await
                .and_then(|verified| refuse_sender_constrained(&verified).map(|()| verified)),
        }
        .map_err(refused)?;
        let client = match verified
            .matched_client_id()
            .map_err(|_| refused(OidcError::ClientNotAllowed))?
        {
            Some(client) => Some(client.to_owned()),
            None => verified
                .claims
                .azp
                .clone()
                .filter(|client| !client.is_empty())
                .or_else(|| {
                    verified
                        .claims
                        .client_id
                        .clone()
                        .filter(|client| !client.is_empty())
                }),
        };
        let settle = |declared: &DeclaredKinds| {
            caller_kind(declared, client.as_deref(), &verified.claims, &self.names).map_err(
                |error| {
                    refused(match error {
                        CallerKindError::Conflict => OidcError::ActorKindConflict,
                        CallerKindError::Claim(_) => OidcError::ActorKindMalformed,
                    })
                },
            )
        };
        let kind = match delegated {
            None => {
                let kind = settle(&entry.declared)?;
                refuse_identity_only(&kind, &verified.scopes).map_err(refused)?;
                kind
            }
            Some(delegated) => {
                if verified.claims.extra.contains_key("may_act") {
                    return Err(refused(OidcError::DelegationNotAccepted));
                }
                if let Some(act) = verified.claims.extra.get("act") {
                    if !is_valid_single_act(act) || !delegated(&verified) {
                        return Err(refused(OidcError::DelegationNotAccepted));
                    }
                    // The kind claim describes the person, so it decides nothing, but
                    // it must still be readable.
                    settle(&DeclaredKinds::None)?;
                    CallerKind::Declared(ActorKind::Agent)
                } else {
                    let kind = settle(&entry.declared)?;
                    refuse_identity_only(&kind, &verified.scopes).map_err(refused)?;
                    kind
                }
            }
        };
        Ok(VerifiedCaller {
            issuer_id: Arc::clone(&entry.id),
            token: verified,
            kind,
        })
    }
}

/// RFC 7800 confirmation claim. A token that carries it is valid only with a
/// matching proof of possession, such as DPoP or mutual TLS.
const CONFIRMATION_CLAIM: &str = "cnf";

/// Refuse any verified token carrying a `cnf` confirmation claim with
/// [`OidcError::SenderConstrained`].
///
/// Admitting a sender-constrained token as an ordinary bearer would discard the
/// constraint the authorization server issued it under.
/// [`TokenVerifier::verify`], [`TokenVerifier::verify_with_peer_policy`] and
/// the delegating path of [`IssuerSet::verify_with_delegation`] call this
/// helper before any delegation decision.
pub fn refuse_sender_constrained(token: &VerifiedToken) -> Result<(), OidcError> {
    if token.claims.extra.contains_key(CONFIRMATION_CLAIM) {
        return Err(OidcError::SenderConstrained);
    }
    Ok(())
}

/// Refuse any verified token carrying an `act` or `may_act` claim with
/// [`OidcError::DelegationNotAccepted`].
///
/// [`TokenVerifier::verify`] and [`TokenVerifier::verify_with_peer_policy`]
/// call this helper, so [`IssuerSet::verify`] and every direct caller of those
/// methods enforce the same boundary.
pub fn refuse_delegated_token(token: &VerifiedToken) -> Result<(), OidcError> {
    if token.claims.extra.contains_key("act") || token.claims.extra.contains_key("may_act") {
        return Err(OidcError::DelegationNotAccepted);
    }
    Ok(())
}

/// True when an `act` claim is a non-empty JSON object carrying no nested
/// `act` or `may_act` member.
fn is_valid_single_act(act: &serde_json::Value) -> bool {
    act.as_object().is_some_and(|object| {
        !object.is_empty() && !object.contains_key("act") && !object.contains_key("may_act")
    })
}

/// The `iss` of a credential shaped like a signed token, read before any key
/// work. `None` when the payload names no issuer as a non-empty string.
fn untrusted_issuer(token: &str) -> Result<Option<String>, OidcError> {
    if token.split('.').count() != 3 || decode_header(token).is_err() {
        return Err(OidcError::MalformedToken);
    }
    let claims = untrusted_payload(token).ok_or(OidcError::MalformedToken)?;
    Ok(issuer_claim(&claims))
}

#[cfg(test)]
#[path = "issuer_set_tests.rs"]
mod tests;
