// SPDX-License-Identifier: Apache-2.0

//! Derive identity facts from a bearer-token service's selected inbound issuer.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use crate::identity_facts::{
    self, AccessProfile, ActorKind, Admission, ClaimType, IdentityFacts, ACTOR_KIND_CLAIM,
};
use crate::{Admitted, CallerIssuerEntry, CallerIssuers, ClientRule, DeclaredActorKind};

#[derive(Debug, thiserror::Error)]
pub enum FactsError {
    #[error("identity.facts.issuer-required: select an issuer entry with --issuer")]
    IssuerRequired,
    #[error("identity.facts.unknown-issuer: --issuer names no entry in the selected issuer set")]
    UnknownIssuer,
    #[error("identity.facts.unstatable: {0}")]
    Unstatable(&'static str),
    #[error("identity.facts.unstatable: {0}")]
    InvalidFacts(String),
    #[error("identity-facts.output-exists: choose a new output file")]
    OutputExists,
    #[error("identity-facts.output-failed: {0}")]
    Output(#[source] std::io::Error),
}

/// State one inbound access profile using only the issuer entry and the
/// scopes the service checks. A caller can narrow the profile to the same
/// clients as its issuer admission rule.
pub fn inbound_facts<E: CallerIssuerEntry>(
    product: &str,
    profile: &str,
    issuers: &CallerIssuers<E>,
    selected: Option<&str>,
    scopes: Vec<String>,
    limit_requesters: bool,
) -> Result<IdentityFacts, FactsError> {
    let entry = if let Some(selected) = selected {
        issuers
            .iter()
            .find_map(|(id, entry)| (id.as_str() == selected).then_some(entry))
            .ok_or(FactsError::UnknownIssuer)?
    } else if issuers.len() == 1 {
        issuers.iter().next().expect("one issuer").1
    } else {
        return Err(FactsError::IssuerRequired);
    };

    let core = entry.core();
    let clients = match core.allowed_clients.admitted() {
        Admitted::Listed(clients) => Admission::Clients(clients.to_vec()),
        Admitted::Unrestricted => Admission::Unrestricted,
        Admitted::FromPackage | Admitted::FromAccessProfiles => {
            return Err(FactsError::Unstatable(
                "allowedClients needs a concrete client list",
            ));
        }
    };
    let requester_clients = if limit_requesters {
        match &clients {
            Admission::Clients(clients) => Some(clients.clone()),
            Admission::Unrestricted => {
                return Err(FactsError::Unstatable(
                    "requesterClients needs a concrete client list",
                ));
            }
        }
    } else {
        None
    };
    let kind = if let Some(kinds) = &core.client_actor_kinds {
        let error = || {
            FactsError::Unstatable("clientActorKinds must assign one kind to every admitted client")
        };
        let Admission::Clients(clients) = &clients else {
            return Err(error());
        };
        let find = |id: &str| {
            kinds
                .get()
                .0
                .iter()
                .find_map(|(client, kind)| (client.as_str() == id).then_some(*kind))
        };
        let kind = clients.first().and_then(|id| find(id)).ok_or_else(error)?;
        if clients.iter().any(|client| find(client) != Some(kind)) {
            return Err(error());
        }
        Some(kind)
    } else {
        core.actor_kind.as_ref().map(|kind| kind.get().0)
    };
    let mut facts = IdentityFacts::new(
        product,
        core.provider.issuer.as_str(),
        &core.provider.audience,
        clients,
    );
    let actor_kind = kind.map(|kind| {
        facts
            .claims
            .insert(ACTOR_KIND_CLAIM.to_owned(), ClaimType::String);
        match kind {
            DeclaredActorKind::Human => ActorKind::Human,
            DeclaredActorKind::Agent => ActorKind::Agent,
            DeclaredActorKind::Service => ActorKind::Service,
        }
    });
    let mut selected_by = BTreeMap::new();
    let scope_claim = core.scope_claim.get().as_str();
    if scope_claim != "scope" {
        if !identity_facts::valid_claim_name(scope_claim)
            || identity_facts::protected_attribute(scope_claim)
            || scope_claim == ACTOR_KIND_CLAIM
        {
            return Err(FactsError::Unstatable(
                "scopeClaim cannot be expressed as an identity facts claim",
            ));
        }
        facts
            .claims
            .insert(scope_claim.to_owned(), ClaimType::StringArray);
        selected_by.insert(scope_claim.to_owned(), scopes.clone());
    }
    facts.access_profiles.push(AccessProfile {
        id: profile.to_owned(),
        scopes,
        purposes: Vec::new(),
        requester_clients,
        exchange: None,
        selected_by,
        actor_kind,
        required_claims: Vec::new(),
        admitted_actor_kinds: Vec::new(),
        refused_claims: Vec::new(),
    });
    Ok(facts)
}

/// Validate the complete document before opening the output exclusively.
pub fn write_facts(output: &Path, facts: &IdentityFacts) -> Result<(), FactsError> {
    let yaml = facts
        .to_yaml()
        .map_err(|_| FactsError::Unstatable("the facts could not be encoded"))?;
    identity_facts::read("identity-facts", yaml.as_bytes())
        .map_err(|report| FactsError::InvalidFacts(report.render_human()))?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(output).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            FactsError::OutputExists
        } else {
            FactsError::Output(error)
        }
    })?;
    file.write_all(yaml.as_bytes())
        .map_err(FactsError::Output)?;
    file.sync_all().map_err(FactsError::Output)
}

/// Report a finite authoring result using the CLI domain and I/O exit classes.
pub fn finish(result: Result<(), FactsError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            if matches!(error, FactsError::Output(_)) {
                ExitCode::from(3)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
