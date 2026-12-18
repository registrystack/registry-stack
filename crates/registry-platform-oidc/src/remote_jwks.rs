//! Parsing a key set fetched from an issuer, key by key.
//!
//! The issuer decides what its key set holds, and it may publish keys this
//! crate cannot use beside the ones it signs our tokens with: a key type the
//! JWK parser does not know, such as an RFC 9964 `AKP` ML-DSA key, a curve it
//! does not know, such as an `OKP` X25519 encryption key, or a key with a
//! member missing. RFC 7517 section 5 asks a consumer to ignore a key whose
//! type it does not understand. Parsing the set as one value would instead
//! refuse every key in it because of one.
//!
//! An operator-authored static key set is not parsed here: the operator can
//! fix the file, so [`crate::parse_static_jwks`] refuses it and names the key.

use std::collections::HashMap;

use jsonwebtoken::jwk::Jwk;
use serde::Deserialize as _;
use serde_json::Value;

use crate::OidcError;

/// The keys of a fetched key set that parsed, by `kid`, and how many did not.
#[derive(Debug)]
pub(crate) struct RemoteKeySet {
    pub(crate) keys: HashMap<String, Jwk>,
    pub(crate) skipped: usize,
}

/// Parse a fetched key set document, keeping each key that parses as a JWK
/// and counting each one that does not.
///
/// A document that is not JSON, or has no `keys` array, is
/// [`OidcError::Parse`]. A document whose keys all failed to parse is
/// [`OidcError::EmptyKeySet`], so it is handled as a failed refresh rather
/// than as an issuer that withdrew every key. A key without a `kid` is
/// dropped without being counted, as before: no token can select it.
///
/// A skipped key never enters the set, so it cannot shadow or replace a
/// usable key that shares its `kid`. Between usable keys that share a `kid`,
/// the later one in the document is kept, as before.
pub(crate) fn parse_remote_jwks(body: &[u8]) -> Result<RemoteKeySet, OidcError> {
    let document: Value = serde_json::from_slice(body).map_err(|_| OidcError::Parse)?;
    let Some(Value::Array(members)) = document.get("keys") else {
        return Err(OidcError::Parse);
    };
    let mut keys = HashMap::new();
    let mut skipped = 0;
    for member in members {
        match Jwk::deserialize(member) {
            Ok(jwk) => {
                if let Some(kid) = jwk.common.key_id.clone() {
                    keys.insert(kid, jwk);
                }
            }
            Err(_) => skipped += 1,
        }
    }
    if keys.is_empty() && skipped > 0 {
        return Err(OidcError::EmptyKeySet);
    }
    Ok(RemoteKeySet { keys, skipped })
}

#[cfg(test)]
#[path = "remote_jwks_tests.rs"]
mod tests;
