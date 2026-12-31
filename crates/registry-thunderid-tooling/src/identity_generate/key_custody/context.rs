// SPDX-License-Identifier: Apache-2.0
//! The product host owns the private file. The launcher sees paths only.
use super::super::{
    flow_pages::{CLIENT, PUBLIC_CONTEXT},
    Projection,
};
use super::*;
use std::fs;

fn invalid(message: &'static str) -> ToolingError {
    ToolingError::IdentityRefused {
        code: "identity.deployment.flow-call-context",
        location: "session.yaml:/callContext/signingKeyRef".to_owned(),
        message,
    }
}

fn unreadable() -> ToolingError {
    invalid("Cannot read the call-context key. Check its file, owner and permissions. No key was replaced.")
}

fn mismatch() -> ToolingError {
    invalid("The call-context keys differ. Use the same Session key and its matching public file for Flow.")
}

fn reference(settings: &Value) -> Result<Option<SecretReference>, ToolingError> {
    let Some(context) = settings.get("callContext") else {
        return Ok(None);
    };
    context["signingKeyRef"].as_str()
        .and_then(|value| SecretReference::parse(value).ok())
        .filter(|value| value.provider() == SecretProvider::File)
        .map(Some)
        .ok_or_else(|| invalid("Set callContext.signingKeyRef to a dedicated file key, or omit callContext for a new key."))
}

fn read(root: &Path, reference: &SecretReference) -> Result<Zeroizing<Vec<u8>>, ToolingError> {
    let secret = SecretResolver::new([SecretProvider::File], root)
        .and_then(|resolver| resolver.resolve_binary_reference(reference))
        .map_err(|_signing_file_resolution| unreadable())?;
    Ok(Zeroizing::new(secret.expose_secret().to_vec()))
}

fn parse(bytes: &[u8]) -> Result<PrivateJwk, ToolingError> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| PrivateJwk::parse(text).ok())
        .ok_or_else(|| {
            invalid("Invalid signing file. Use a private call-context JWK with its public key.")
        })
}

fn public(bytes: &[u8]) -> Result<PublicJwk, ToolingError> {
    let key = parse(bytes)?;
    if !matches!(key.alg.as_deref(), Some("ES256" | "ML-DSA-65"))
        || key.kid.as_ref().is_none_or(|id| {
            id.trim().is_empty() || id.len() > 1024 || id.chars().any(char::is_control)
        })
    {
        return Err(invalid(
            "Use an ES256 or ML-DSA-65 call-context key with a valid key ID.",
        ));
    }
    let public = key.public();
    // A well-formed JWK alone does not establish that its halves match.
    let probe = b"Registry Session call-context key check";
    let signature =
        registry_platform_crypto::sign(probe, &key).map_err(|_key_probe_signing| mismatch())?;
    registry_platform_crypto::verify(probe, &signature, &public)
        .map_err(|_key_probe_verification| mismatch())?;
    Ok(public)
}

fn previous_key(
    root: &Path,
    receipt: &Value,
) -> Result<(SecretReference, Zeroizing<Vec<u8>>), ToolingError> {
    let previous = super::super::session_exchange::read(Some(&root.join("session.yaml")))
        .map_err(|_previous_session_config| unreadable())?;
    if receipt["inputs"]["sessionRuntime"]["digest"].as_str() != previous.runtime_digest.as_deref()
    {
        return Err(mismatch());
    }
    let settings = previous
        .session_document
        .ok_or_else(unreadable)?
        .to_json_value();
    let reference = reference(&settings)?.ok_or_else(unreadable)?;
    let directory = std::path::absolute(root.join("secrets/session"))
        .map_err(|_session_directory_error| unreadable())?;
    let private = read(&directory, &reference)?;
    let document =
        read_bounded(&root.join(PUBLIC_CONTEXT)).map_err(|_public_key_file_error| unreadable())?;
    let stated: Value =
        serde_json::from_slice(&document).map_err(|_malformed_public_keys| mismatch())?;
    if stated != json!({"keys": [public(&private)?]}) {
        return Err(mismatch());
    }
    Ok((reference, private))
}

fn uses_reference(value: &Value, reference: &str) -> bool {
    match value {
        Value::Array(values) => values.iter().any(|entry| uses_reference(entry, reference)),
        Value::Object(entries) => entries
            .values()
            .any(|entry| uses_reference(entry, reference)),
        _ => value == reference,
    }
}

pub(super) fn prepare(
    projection: &Projection,
    previous: Option<&(&Path, Value)>,
    keys: &mut FunctionKeys,
) -> Result<(), ToolingError> {
    let settings = projection
        .session_document
        .as_ref()
        .ok_or_else(|| invalid("Pass the Session runtime file for the Flow page."))?
        .to_json_value();
    let prior = previous
        .filter(|(_, receipt)| receipt["clients"].get(CLIENT).is_some())
        .map(|(root, receipt)| previous_key(root, receipt))
        .transpose()?;
    let reference = reference(&settings)?
        .or_else(|| prior.as_ref().map(|(id, _)| id.clone()))
        .unwrap_or_else(|| {
            SecretReference::parse("secret:file/session-call-context.jwk").expect("fixed file name")
        });
    if prior.as_ref().is_some_and(|(id, _)| id != &reference) {
        return Err(mismatch());
    }
    if settings.as_object().is_some_and(|fields| {
        fields
            .iter()
            .any(|(name, value)| name != "callContext" && uses_reference(value, reference.as_str()))
    }) {
        return Err(invalid(
            "Use a dedicated call-context key. Session already uses this file for another purpose.",
        ));
    }
    // A resolver error is never evidence of absence. Only ENOENT on the
    // requested file permits creation. A dangling link is an existing entry.
    let current = if let Some(provider) = settings.get("secretProviders") {
        let root = provider["file"]["root"]
            .as_str()
            .map(Path::new)
            .filter(|path| path.is_absolute())
            .ok_or_else(unreadable)?;
        match fs::symlink_metadata(root.join(reference.name())) {
            Ok(_) => Some(read(root, &reference)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(root).is_ok_and(|meta| !meta.is_dir()) {
                    return Err(unreadable());
                }
                None
            }
            Err(_key_metadata_error) => return Err(unreadable()),
        }
    } else {
        None
    };
    keys.report.session_created = Some(current.is_none() && prior.is_none());
    let private = match (current, prior) {
        (Some(current), Some((_, old))) => {
            if json!(public(&current)?) != json!(public(&old)?) {
                return Err(mismatch());
            }
            current
        }
        (Some(current), None) => current,
        (None, Some((_, old))) => old,
        (None, None) => mint("session-call-context", Some(&reference))?.private,
    };
    let key = public(&private)?;
    let thumbprint = key.jkt().map_err(|_context_key_thumbprint| mismatch())?;
    for bytes in keys.private.values() {
        if parse(bytes)?
            .public()
            .jkt()
            .map_err(|_client_key_thumbprint| mismatch())?
            == thumbprint
        {
            return Err(invalid(
                "Use a dedicated call-context key. A client already uses this key.",
            ));
        }
    }
    let path = format!("secrets/session/{}", reference.name());
    if keys.private.insert(path, private).is_some() {
        return Err(invalid("Use a separate file for the call-context key."));
    }
    keys.context = Some((reference, encode(&json!({"keys": [key]}))?));
    Ok(())
}
