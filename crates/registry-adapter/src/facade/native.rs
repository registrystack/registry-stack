// SPDX-License-Identifier: Apache-2.0
//! Opt-in pin for trusted machine calls. A pin identifies the authenticated
//! caller, grant, loaded artifacts and source. It grants no permission, says
//! nothing about provider outcomes and cannot turn a gateway read into a write.

use super::{Caller, FacadeState, HeaderMap, HeaderValue, Response, PIN_HEADER};
use registry_platform_config::sha256_uri;

const PROFILE: &str = "x-registry-adapter-native-profile";
const PIN: &str = "x-registry-adapter-native-binding";
const RETENTION: &str = "x-registry-adapter-retention-seconds";

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn binding(state: &FacadeState, caller: &Caller, headers: &HeaderMap) -> Option<(String, u64)> {
    let loaded = &state.loaded;
    let profile = single(headers, PROFILE)?;
    let access = loaded.project.access_profiles.get(profile)?;
    let origin = loaded.single_attempt_origin_digest.as_deref()?;
    let seconds = loaded
        .runtime
        .idempotency
        .as_ref()?
        .response_retention_seconds
        .get();
    if state.idempotency.is_none()
        || access.scopes.is_empty()
        || !access
            .scopes
            .iter()
            .all(|scope| caller.scopes.iter().any(|s| s == scope.as_str()))
        || loaded.served.is_empty()
        || !loaded.served.iter().all(|op| {
            access
                .operations
                .iter()
                .any(|id| id.as_str() == op.operation)
                && access
                    .record_types
                    .iter()
                    .any(|id| id.as_str() == op.record_type)
        })
    {
        return None;
    }
    let bytes = serde_json::to_vec(&(
        "registry-adapter/native-single-attempt/v1",
        &state.effective_contract.digest,
        loaded.runtime.id.as_str(),
        profile,
        origin,
        // Pin endpoint configuration including credential and trust profile
        // references. Resolved credentials never enter the contract.
        &loaded.runtime.endpoints,
        seconds,
        state.audit.caller_reference(caller),
        &caller.client_id,
    ))
    .ok()?;
    Some((sha256_uri(&bytes), seconds))
}

/// Discovery runs after authentication and the audit readiness check. It
/// performs no source I/O. Never disclose a pin on an incomplete grant.
pub(super) fn describe(
    state: &FacadeState,
    caller: &Caller,
    headers: &HeaderMap,
    reply: &mut Response,
) -> Option<()> {
    if !headers.contains_key(PROFILE) && !headers.contains_key(PIN) {
        return Some(());
    }
    let (digest, seconds) = binding(state, caller, headers)?;
    if (headers.contains_key(PIN) && single(headers, PIN)? != digest)
        || (headers.contains_key(PIN_HEADER)
            && single(headers, PIN_HEADER)? != state.effective_contract.digest)
    {
        return None;
    }
    let out = reply.headers_mut();
    out.insert(PIN, HeaderValue::from_str(&digest).ok()?);
    out.insert(RETENTION, HeaderValue::from(seconds));
    Some(())
}

/// Recompute on the exact serving replica with the caller of this request.
/// Recheck before reading the body, even if discovery just succeeded.
pub(super) fn matches(state: &FacadeState, caller: &Caller, headers: &HeaderMap) -> bool {
    if !headers.contains_key(PROFILE) && !headers.contains_key(PIN) {
        return true;
    }
    single(headers, PIN_HEADER) == Some(state.effective_contract.digest.as_str())
        && binding(state, caller, headers)
            .is_some_and(|(digest, _)| single(headers, PIN) == Some(digest.as_str()))
}
