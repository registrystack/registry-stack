//! Merge product identity facts and retain the tooling API for existing writers.

use std::collections::{BTreeMap, BTreeSet};

use crate::ToolingError;
pub use registry_platform_config::identity_facts::*;

pub fn read(file: &str, bytes: &[u8]) -> Result<IdentityFacts, ToolingError> {
    registry_platform_config::identity_facts::read(file, bytes).map_err(|report| {
        ToolingError::FileRefused {
            what: "an identity facts document",
            fix: "Regenerate it with the product's `generate identity-facts` command.",
            report: Box::new(report),
        }
    })
}

/// One product instance's facts after merging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductFacts {
    /// The product name stated in the facts document.
    pub product: String,
    pub audience: String,
    pub delegating_clients: Vec<String>,
    pub allowed_clients: Admission,
    pub access_profiles: BTreeMap<String, AccessProfile>,
    /// The claims this product reads, with their types.
    pub claims: BTreeMap<String, ClaimType>,
    /// The product's call context verifier and how its keys compare with
    /// the access-token issuer keys. `None`: it verifies no call context.
    pub call_context: Option<CallContextFacts>,
}

/// The facts of every product in one deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedFacts {
    /// The one issuer every product trusts.
    pub issuer: String,
    /// Instances keyed by product name for a single instance, or by audience
    /// name for a product with several instances.
    pub products: BTreeMap<String, ProductFacts>,
    /// Every claim any product reads, with its one type.
    pub claims: BTreeMap<String, ClaimType>,
    pub assertion_issuers: BTreeMap<String, AssertionIssuer>,
}

fn refuse(code: &'static str, message: &'static str, location: String) -> ToolingError {
    ToolingError::IdentityRefused {
        code,
        message,
        location,
    }
}

/// Merge the facts documents of several products. Refuses when the products
/// trust different issuers, when one claim is declared with two types, when
/// a product or an audience is stated twice, or when an assertion issuer is
/// stated two different ways. `facts[n]` in a refusal is the n-th document.
pub fn merge(documents: Vec<IdentityFacts>) -> Result<MergedFacts, ToolingError> {
    merge_with_person_audience(documents, None)
}

/// The product that always keeps its own audience.
const CASEWORK: &str = "casework";
/// The one member that may check task grants.
const REGISTER: &str = "breg";
/// The only products that may share the person audience: the ones a person
/// calls from a page.
const PERSON_AUDIENCE_PRODUCTS: [&str; 2] = ["breg", "documents"];

/// [`merge`], where the products whose audience is `person_audience` may
/// share it. Each such member must pass the membership checks: it is one of
/// [`PERSON_AUDIENCE_PRODUCTS`], states no exchange profile and no
/// institutional-grant assertion issuer unless it is the register, lists its
/// clients, and states no
/// scope another member states. No exchange may name the person audience as
/// its bootstrap resource, and a declared person audience needs a member.
/// Every other shared audience is refused.
pub fn merge_with_person_audience(
    documents: Vec<IdentityFacts>,
    person_audience: Option<&str>,
) -> Result<MergedFacts, ToolingError> {
    merge_with_audiences(documents, person_audience, &BTreeMap::new())
}

/// [`merge_with_person_audience`] with the deployment's map from names to
/// audiences. Only products stated more than once use these names as references.
pub fn merge_with_audiences(
    documents: Vec<IdentityFacts>,
    person_audience: Option<&str>,
    audiences: &BTreeMap<String, String>,
) -> Result<MergedFacts, ToolingError> {
    if person_audience.is_some_and(|audience| !crate::validate::valid_resource_uri(audience)) {
        return Err(refuse(
            "identity.person-audience.invalid",
            "personAudience is not an absolute URI. Write an absolute URI such as urn:registry:person.",
            "deployment/personAudience".to_owned(),
        ));
    }
    let Some(first) = documents.first() else {
        return Err(refuse(
            "identity.facts.none",
            "no identity facts were supplied",
            "facts".to_owned(),
        ));
    };
    let issuer = first.issuer.clone();
    let mut merged = MergedFacts {
        issuer,
        products: BTreeMap::new(),
        claims: BTreeMap::new(),
        assertion_issuers: BTreeMap::new(),
    };
    if let Some(audience) = person_audience {
        for (index, facts) in documents.iter().enumerate() {
            for (position, profile) in facts.access_profiles.iter().enumerate() {
                if profile
                    .exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.bootstrap_audience == audience)
                {
                    return Err(refuse(
                        "identity.person-audience.bootstrap-audience",
                        "an exchange names the person audience as its bootstrap resource, so a client holding the bootstrap scope would hold a member's permission. Give the bootstrap resource its own audience.",
                        format!(
                            "facts[{index}]/accessProfiles/{position}/exchange/bootstrapAudience"
                        ),
                    ));
                }
            }
        }
    }
    if person_audience
        .is_some_and(|audience| documents.iter().all(|facts| facts.audience != audience))
    {
        return Err(refuse(
            "identity.person-audience.unused",
            "no product's facts state the declared personAudience as their audience, so it is a typo or no product shares it. Correct personAudience or the products' audience.",
            "deployment/personAudience".to_owned(),
        ));
    }
    let mut product_audiences: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut stated_audiences = BTreeSet::new();
    let mut member_scopes = BTreeSet::new();
    let mut issuer_urls: BTreeMap<String, String> = BTreeMap::new();
    for (index, facts) in documents.iter().enumerate() {
        let location = format!("facts[{index}]");
        if facts.issuer != merged.issuer {
            return Err(refuse(
                "identity.facts.issuer-mismatch",
                "the products trust different issuers",
                format!("{location}/issuer"),
            ));
        }
        if !product_audiences
            .entry(&facts.product)
            .or_default()
            .insert(&facts.audience)
        {
            return Err(refuse(
                "identity.facts.duplicate-product",
                "one product states its facts twice for one audience. Supply each facts file once, and give each instance of the product its own audience.",
                format!("{location}/product"),
            ));
        }
        let member = person_audience == Some(facts.audience.as_str());
        if member {
            check_person_member(facts, &location, &mut member_scopes)?;
        }
        if !stated_audiences.insert(&facts.audience) && !member {
            return Err(refuse(
                "identity.facts.duplicate-audience",
                "two products share one audience",
                format!("{location}/audience"),
            ));
        }
        for (name, kind) in &facts.claims {
            if merged
                .claims
                .insert(name.clone(), *kind)
                .is_some_and(|prior| prior != *kind)
            {
                return Err(refuse(
                    "identity.facts.claim-conflict",
                    "one claim is declared with two types",
                    format!("{location}/claims"),
                ));
            }
        }
        for (position, issuer) in facts.assertion_issuers.iter().enumerate() {
            let at = format!("{location}/assertionIssuers/{position}");
            match merged.assertion_issuers.get(&issuer.id) {
                Some(existing) if existing != issuer => {
                    return Err(refuse(
                        "identity.facts.assertion-issuer-conflict",
                        "one assertion issuer id is stated two different ways",
                        at,
                    ));
                }
                Some(_) => {}
                None => {
                    if issuer_urls
                        .insert(issuer.issuer.clone(), issuer.id.clone())
                        .is_some()
                    {
                        return Err(refuse(
                            "identity.facts.assertion-issuer-conflict",
                            "one assertion issuer URL is declared under two ids",
                            at,
                        ));
                    }
                    merged
                        .assertion_issuers
                        .insert(issuer.id.clone(), issuer.clone());
                }
            }
        }
    }

    // Resolve names only after checking every document, so a repeated pair
    // is reported even when the deployment supplies no names.
    let names_by_audience: BTreeMap<_, _> = audiences
        .iter()
        .map(|(name, audience)| (audience, name))
        .collect();
    let mut references = Vec::with_capacity(documents.len());
    for (index, facts) in documents.iter().enumerate() {
        let reference = if product_audiences[facts.product.as_str()].len() == 1 {
            &facts.product
        } else if let Some(&name) = names_by_audience.get(&facts.audience) {
            name
        } else {
            return Err(refuse(
                "identity.facts.instance-unnamed",
                "several identity facts documents state this product, and this one's audience has no name. Name the audience under audiences in the deployment file.",
                format!("facts[{index}]/audience"),
            ));
        };
        references.push(reference.clone());
    }
    for (name, audience) in audiences {
        if !stated_audiences.contains(audience) {
            return Err(refuse(
                "identity.deployment.unknown-audience",
                "audiences names an audience that no supplied identity facts document states. Correct the audience, or supply that product's identity facts.",
                format!("deployment/audiences/{name}"),
            ));
        }
    }
    for (reference, facts) in references.into_iter().zip(documents) {
        if merged.products.contains_key(&reference) {
            return Err(refuse(
                "identity.deployment.audience-name-taken",
                "an audiences name is also the name of another product in the supplied identity facts. Choose a name no other product uses.",
                format!("deployment/audiences/{reference}"),
            ));
        }
        merged.products.insert(
            reference,
            ProductFacts {
                product: facts.product,
                audience: facts.audience,
                delegating_clients: facts.delegating_clients,
                allowed_clients: facts.allowed_clients,
                access_profiles: facts
                    .access_profiles
                    .into_iter()
                    .map(|profile| (profile.id.clone(), profile))
                    .collect(),
                claims: facts.claims,
                call_context: facts.call_context,
            },
        );
    }
    Ok(merged)
}

/// The checks a product passes to share the person audience. `scopes` holds
/// the scope names of the members seen so far.
fn check_person_member(
    facts: &IdentityFacts,
    location: &str,
    scopes: &mut BTreeSet<String>,
) -> Result<(), ToolingError> {
    if facts.product == CASEWORK {
        return Err(refuse(
            "identity.person-audience.casework-member",
            "casework shares the person audience. Give casework its own audience.",
            format!("{location}/audience"),
        ));
    }
    if !PERSON_AUDIENCE_PRODUCTS.contains(&facts.product.as_str()) {
        return Err(refuse(
            "identity.person-audience.not-a-member-product",
            "only breg and documents may share the person audience. Give the product its own audience.",
            format!("{location}/audience"),
        ));
    }
    // The register is the one member that may check task grants.
    if facts.product != REGISTER
        && (facts
            .access_profiles
            .iter()
            .any(|profile| profile.exchange.is_some())
            || facts
                .assertion_issuers
                .iter()
                .any(|issuer| issuer.mapping == AssertionMapping::InstitutionalGrant))
    {
        return Err(refuse(
            "identity.person-audience.task-grant-member",
            "only the register may check task grants in the person audience, and this member states an exchange profile or an institutional-grant assertion issuer. Give the product its own audience.",
            format!("{location}/accessProfiles"),
        ));
    }
    if facts.allowed_clients == Admission::Unrestricted {
        return Err(refuse(
            "identity.person-audience.unrestricted-member",
            "a member admits every client. List the clients the product admits.",
            format!("{location}/allowedClients"),
        ));
    }
    // A product's own profiles may repeat a scope; another member may not.
    for (index, profile) in facts.access_profiles.iter().enumerate() {
        if profile.scopes.iter().any(|scope| scopes.contains(scope)) {
            return Err(refuse(
                "identity.person-audience.shared-scope",
                "two members state one scope name, which one resource server would merge into one permission. Rename the scope in one product.",
                format!("{location}/accessProfiles/{index}"),
            ));
        }
    }
    scopes.extend(
        facts
            .access_profiles
            .iter()
            .flat_map(|profile| profile.scopes.iter().cloned()),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    include!("identity_facts_tests.rs");
}
