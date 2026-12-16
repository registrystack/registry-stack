// SPDX-License-Identifier: Apache-2.0
//! The `callContext` member of a product's identity facts: how the product's
//! call context verifier keys compare with its access-token issuer keys.

use registry_platform_config::identity_facts::{has_template_syntax, valid_text, CallContextFacts};
use registry_platform_config::{JwksSource, SecretReference, SecretResolver};
use registry_platform_crypto::{parse_json_strict, PublicJwk};

/// The `callContext` member a product's facts writer records: `None` when the
/// product configures no call context verifier (`call_context` is the
/// verifier's key set reference), otherwise how the key set compares with
/// every access-token issuer entry, given by its id and key source.
///
/// Only key sets this machine holds are read, through the resolver's public
/// document rule, and keys are compared by RFC 7638 thumbprint, so a copy
/// under another file name or `kid` is found. Nothing is fetched. An issuer
/// whose keys are fetched at run time, or a key set that is absent, unreadable
/// or holds a key this crate cannot read, is not compared; a reused key among
/// the readable ones outranks that.
pub fn call_context_facts<'a>(
    call_context: Option<&SecretReference>,
    issuers: impl IntoIterator<Item = (&'a str, &'a JwksSource)>,
    resolver: &SecretResolver,
) -> Option<CallContextFacts> {
    let call_context = call_context?;
    let Some((signing, mut compared)) = resolver
        .resolve_public_document_reference(call_context)
        .ok()
        .and_then(|document| thumbprints(document.expose_secret()))
    else {
        return Some(CallContextFacts::NotCompared {});
    };
    for (issuer_id, source) in issuers {
        let keys = match source {
            JwksSource::Static { document_ref } | JwksSource::TestIssuer { document_ref } => {
                resolver
                    .resolve_public_document(document_ref)
                    .ok()
                    .and_then(|document| thumbprints(document.expose_secret()))
            }
            JwksSource::Discovery {} | JwksSource::Uri { .. } => None,
        };
        let Some((keys, read_all)) = keys else {
            compared = false;
            continue;
        };
        compared &= read_all;
        for (thumbprint, kid) in keys {
            if let Some((_, signing_kid)) = signing.iter().find(|(key, _)| *key == thumbprint) {
                let kid = kid
                    .or_else(|| signing_kid.clone())
                    .filter(|kid| valid_text(kid) && !has_template_syntax(kid));
                return Some(CallContextFacts::Reused {
                    issuer_id: issuer_id.to_owned(),
                    kid,
                });
            }
        }
    }
    Some(if compared {
        CallContextFacts::ComparedClean {}
    } else {
        CallContextFacts::NotCompared {}
    })
}

/// A key's RFC 7638 thumbprint and its `kid`.
type Thumbprint = (String, Option<String>);

/// The thumbprint and `kid` of every key this crate can read in a public JWKS
/// document, and whether it read every key; `None` when the document is not
/// a key set. An unreadable key leaves the others comparable, so it cannot
/// hide a reused one.
fn thumbprints(document: &[u8]) -> Option<(Vec<Thumbprint>, bool)> {
    let document = parse_json_strict(document).ok()?;
    let members = document.get("keys")?.as_array()?;
    let keys: Vec<_> = members
        .iter()
        .filter_map(|key| {
            let key = PublicJwk::parse(&key.to_string()).ok()?;
            Some((key.jkt().ok()?, key.kid))
        })
        .collect();
    let read_all = keys.len() == members.len();
    Some((keys, read_all))
}

#[cfg(test)]
#[path = "identity_facts_tests.rs"]
mod tests;
