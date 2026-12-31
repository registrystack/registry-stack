// SPDX-License-Identifier: Apache-2.0

use super::functions::{jwks_file, signing_directory, FunctionBindings};
use super::{
    digest_of, key_file_refusal, read_bounded, ClientKeyAction, FunctionKeyChange,
    FunctionKeyOptions, FunctionKeys,
};
use crate::ToolingError;
use registry_platform_config::{SecretProvider, SecretReference, SecretResolver};
use registry_platform_crypto::{
    generate_private_jwk, GeneratedKeyAlgorithm, PrivateJwk, PublicJwk,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

mod context;

pub(super) fn prepare(
    bindings: &FunctionBindings,
    jwks: &mut BTreeMap<String, Vec<u8>>,
    issuer: Option<&str>,
    options: FunctionKeyOptions<'_>,
    projection: &super::Projection,
) -> Result<FunctionKeys, ToolingError> {
    let previous = options
        .previous
        .map(|directory| {
            let receipt: Value = serde_json::from_slice(
                &read_bounded(&directory.join(super::RECEIPT_FILE))
                    .map_err(|_| refused("the previous identity bundle has no readable receipt"))?,
            )
            .map_err(|_| refused("the previous identity bundle's receipt is invalid"))?;
            if receipt["apiVersion"] != super::RECEIPT_API_VERSION
                || receipt["kind"] != super::RECEIPT_KIND
                || receipt["issuer"].as_str() != issuer
                || !receipt["clients"].is_object()
            {
                return Err(refused(
                    "the previous identity bundle must be complete and use the same issuer",
                ));
            }
            Ok((directory, receipt))
        })
        .transpose()?;

    if let Some(change) = options.change {
        if !bindings
            .generated_clients()
            .any(|client| client == change.client())
            || previous
                .as_ref()
                .is_none_or(|(_, receipt)| receipt["clients"].get(change.client()).is_none())
        {
            return Err(refused(
                "rotation requires a generated client in the previous identity bundle",
            ));
        }
    }
    let mut keys = FunctionKeys::default();
    if let Some(clients) = previous
        .as_ref()
        .and_then(|(_, receipt)| receipt["clients"].as_object())
    {
        keys.previous_clients = clients.clone();
    }
    for client in bindings.generated_clients() {
        let path = jwks_file(client);
        if jwks.contains_key(&path) {
            return Err(refused(
                "an authored JWKS uses a generated function key path",
            ));
        }
        let directory = signing_directory(bindings, client);
        let requested_reference = bindings.exchange_keys.get(client);
        let existing = previous
            .as_ref()
            .and_then(|(root, receipt)| {
                if let Some(entry) = receipt["clients"].get(client) {
                    return Some(read_existing(root, directory, &path, entry));
                }
                // A Flow-only sign-in has a dedicated local key, but no
                // exchange client at the issuer. Reuse it only if both
                // halves match the previous receipt's public key digest.
                let reference = requested_reference?;
                let binding = receipt["sessionExchangeClients"].get(client)?;
                let expected = &receipt["inputs"]["publicJwks"][client]["digest"];
                let local = json!({"signingKeyRef": reference, "publicJwksFile": path});
                Some(
                    read_existing(root, directory, &path, &local).and_then(|(key, public)| {
                        if binding["audiences"] != json!([])
                            || *expected != digest_of(&key.preserved_jwks)
                        {
                            return Err(refused(
                                "the previous Session key differs from the identity receipt",
                            ));
                        }
                        Ok((key, public))
                    }),
                )
            })
            .transpose()?;
        if let (Some((active, _)), Some(reference)) = (&existing, requested_reference) {
            if &active.reference != reference {
                return Err(refused(
                    "a reused Session exchange key must use the previous signingKeyRef",
                ));
            }
        }
        let (mut active, public, action) = match (
            existing,
            options.change.filter(|change| change.client() == client),
        ) {
            (Some((_, mut registered)), Some(FunctionKeyChange::Rotate { .. })) => {
                if registered["keys"].as_array().unwrap().len() >= 8 {
                    return Err(refused(
                        "retire a previously rotated key before publishing a ninth public key",
                    ));
                }
                let active = mint(client, requested_reference)?;
                registered["keys"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(active.key.public()));
                (active, encode(&registered)?, ClientKeyAction::Rotated)
            }
            (Some((active, mut registered)), Some(FunctionKeyChange::Retire { kid, .. })) => {
                let list = registered["keys"].as_array_mut().unwrap();
                if list.len() == 1 || active.key.kid.as_deref() == Some(kid) {
                    return Err(refused("the active or last function key cannot be retired"));
                }
                let before = list.len();
                list.retain(|key| key["kid"] != kid);
                if list.len() == before {
                    return Err(refused(
                        "the retired kid is absent from the previous public JWKS",
                    ));
                }
                (active, encode(&registered)?, ClientKeyAction::Kept)
            }
            (Some((mut active, _)), None) => {
                let public = std::mem::take(&mut active.preserved_jwks);
                (active, public, ClientKeyAction::Kept)
            }
            (None, _) => {
                let active = mint(client, requested_reference)?;
                let public = encode(&json!({"keys": [active.key.public()]}))?;
                (active, public, ClientKeyAction::Created)
            }
        };
        keys.report.clients.insert(client.to_owned(), action);
        let file = format!("{directory}/{}", active.reference.name());
        if keys
            .private
            .insert(file, std::mem::take(&mut active.private))
            .is_some()
        {
            return Err(refused(
                "generated signing keys require distinct file names",
            ));
        }
        keys.references.insert(client.to_owned(), active.reference);
        jwks.insert(path, public);
    }
    if bindings.page_client.is_some() {
        context::prepare(projection, previous.as_ref(), &mut keys)?;
    }
    Ok(keys)
}

struct Active {
    reference: SecretReference,
    key: PrivateJwk,
    private: Zeroizing<Vec<u8>>,
    preserved_jwks: Vec<u8>,
}

fn read_existing(
    root: &Path,
    directory: &str,
    public_path: &str,
    entry: &Value,
) -> Result<(Active, Value), ToolingError> {
    let incomplete = || {
        refused(
            "a previously generated function identity lacks a matching private key and public JWKS",
        )
    };
    if entry["publicJwksFile"] != public_path {
        return Err(incomplete());
    }
    let reference = entry["signingKeyRef"]
        .as_str()
        .and_then(|raw| SecretReference::parse(raw).ok())
        .filter(|reference| reference.provider() == SecretProvider::File)
        .ok_or_else(incomplete)?;
    let separated = root.join(directory);
    // Early bundles used a single secrets directory. Their receipt still names the active key.
    let key_root = if separated.exists() {
        separated
    } else {
        root.join("secrets")
    };
    let resolved = SecretResolver::new(
        [SecretProvider::File],
        std::path::absolute(key_root).map_err(|_| incomplete())?,
    )
    .and_then(|resolver| resolver.resolve_reference(&reference))
    .map_err(|_| incomplete())?;
    let private = Zeroizing::new(resolved.expose_secret().to_vec());
    let key = std::str::from_utf8(&private)
        .ok()
        .and_then(|text| PrivateJwk::parse(text).ok())
        .ok_or_else(incomplete)?;
    let preserved_jwks = read_bounded(&root.join(public_path)).map_err(|_| incomplete())?;
    if key_file_refusal(Some(&preserved_jwks)).is_some() {
        return Err(incomplete());
    }
    let registered: Value = serde_json::from_slice(&preserved_jwks).map_err(|_| incomplete())?;
    if !registered["keys"]
        .as_array()
        .unwrap()
        .contains(&json!(key.public()))
    {
        return Err(incomplete());
    }
    Ok((
        Active {
            reference,
            key,
            private,
            preserved_jwks,
        },
        registered,
    ))
}

fn mint(
    client: &str,
    requested_reference: Option<&SecretReference>,
) -> Result<Active, ToolingError> {
    #[derive(Serialize)]
    struct SigningKeyFile<'a> {
        #[serde(flatten)]
        public: PublicJwk,
        d: &'a str,
    }
    let fault = || refused("the function identity signing key could not be generated");
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).map_err(|_| fault())?;
    let kid = key.kid.as_deref().ok_or_else(fault)?;
    let hash = digest_of(kid.as_bytes());
    let reference = match requested_reference {
        Some(reference) => reference.clone(),
        None => {
            SecretReference::parse(format!("secret:file/signing-{client}-{}.jwk", &hash[7..39]))
                .map_err(|_| fault())?
        }
    };
    // The standard PrivateJwk serializer only exposes the public half.
    let mut private = Zeroizing::new(Vec::with_capacity(512));
    let signing_key = SigningKeyFile {
        public: key.public(),
        d: key.d.as_deref().ok_or_else(fault)?,
    };
    serde_json::to_writer(&mut *private, &signing_key).map_err(|_| fault())?;
    Ok(Active {
        reference,
        key,
        private,
        preserved_jwks: Vec::new(),
    })
}

fn encode(value: &Value) -> Result<Vec<u8>, ToolingError> {
    serde_json::to_vec(value).map_err(|_| refused("the public function JWKS could not be encoded"))
}

fn refused(message: &'static str) -> ToolingError {
    ToolingError::IdentityRefused {
        code: "identity.deployment.function-key-custody",
        message,
        location: "function keys".to_owned(),
    }
}
