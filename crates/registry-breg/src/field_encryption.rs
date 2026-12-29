// SPDX-License-Identifier: Apache-2.0

//! Field-encryption key state for restricted Registry Engine fields.
//!
//! One [`FieldEncryptionService`] holds the active data-encryption key (DEK)
//! for a registry. Envelopes are produced and opened by
//! `registry-platform-crypto`'s field primitives under the active key version;
//! older key versions are not held in memory, so a read of an envelope sealed
//! under a superseded version fails closed instead of being skipped.
//!
//! Key state lives in `registry_internal.registry_field_encryption_keys`. The
//! Transit provider activates key version 1 by generating a data key and
//! inserting its wrapped form with `ON CONFLICT DO NOTHING`; when another
//! concurrent activation won the insert, the existing row is loaded and
//! unwrapped instead. Phase 1 holds exactly one row, at key version 1:
//! activation refuses a store that already holds more than one row or a row
//! from any other version, because envelopes sealed under a superseded
//! version cannot be opened and a second row would strand every earlier one.
//! The local-file provider stores only a domain-separated SHA-256 identifier
//! for its uniformly random DEK. The identifier lets startup refuse a changed
//! or mis-mounted file before admitting writes, without persisting the key.
//!
//! Call sites hold an `Option<Arc<FieldEncryptionService>>`; `None` means
//! field encryption is not ready, which is only acceptable while the active
//! package declares no encrypted field.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use registry_platform_config::{SecretError, SecretProvider, SecretReference, SecretResolver};
use registry_platform_crypto::field_encryption::{
    blind_index_hmac, derive_field_aead_key, derive_field_index_key, envelope_key_version,
    open_field, parse_envelope_member, seal_field, FieldAad, FieldCryptoError, FieldKeyInfo,
    FIELD_ENCRYPTION_ALGORITHM,
};
use registry_platform_crypto::transit_datakey::{
    transit_wrapped_key_version, TransitDataKeyClient, TransitDataKeyConfig,
};
use registry_platform_crypto::KeyProviderKind;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio_postgres::GenericClient;
use zeroize::Zeroizing;

use registry_platform_text::{Pipeline, TextStep, TransliterationTable};

use crate::contract::{FieldTypeSource, NormalizationStep};

/// The label recorded for the Transit datakey provider in key rows.
pub const TRANSIT_PROVIDER_KIND: &str = "transit_datakey";
/// The label recorded for the local-file datakey provider in key rows.
pub const LOCAL_FILE_PROVIDER_KIND: &str = "local_datakey_file";

/// Value-free failure while activating or using field-encryption key state.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FieldEncryptionError {
    #[error("the field-encryption data key is unavailable")]
    DataKeyUnavailable,
    #[error("the field-encryption key state is invalid")]
    KeyStateInvalid,
    #[error("the field-encryption key state belongs to another provider")]
    ProviderMismatch,
    #[error("the field-encryption key store is unavailable")]
    KeyStoreUnavailable,
}

impl From<FieldCryptoError> for FieldEncryptionError {
    fn from(_: FieldCryptoError) -> Self {
        Self::KeyStateInvalid
    }
}

impl From<SecretError> for FieldEncryptionError {
    fn from(_: SecretError) -> Self {
        Self::DataKeyUnavailable
    }
}

/// Which custodian holds the registry's field-encryption data keys.
#[derive(Clone, Debug)]
pub enum FieldEncryptionProvider {
    /// Vault/OpenBao Transit, reached through a local Unix-socket proxy.
    Transit(TransitDataKeyConfig),
    /// A base64-encoded 32-byte data key in one owner-only secret file.
    LocalFile { dek_ref: SecretReference },
}

/// One stored key row, as the runtime reads it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredFieldKey {
    pub key_version: i32,
    pub provider_kind: String,
    pub algorithm: String,
    pub key_identifier: String,
    pub wrapped_dek: Option<String>,
    pub transit_key_version: Option<i32>,
}

/// A key row the Transit provider proposes at first activation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewFieldKey {
    pub key_version: i32,
    pub provider_kind: &'static str,
    pub algorithm: &'static str,
    pub key_identifier: String,
    pub wrapped_dek: Option<String>,
    pub transit_key_version: Option<i32>,
    pub activated_package_revision: String,
}

/// Read and first-write access to `registry_field_encryption_keys`.
///
/// Implemented for every PostgreSQL client the runtime can hold, so
/// activation runs on the same connection and transaction discipline as its
/// caller.
#[async_trait]
pub trait FieldKeyStore: Send + Sync {
    /// The newest key row, or `None` before the first activation.
    async fn latest_field_key(&self) -> Result<Option<StoredFieldKey>, FieldEncryptionError>;

    /// The number of stored key rows.
    async fn field_key_row_count(&self) -> Result<u32, FieldEncryptionError>;

    /// Insert the first key row. Returns `false` when a concurrent activation
    /// already inserted a row for that version.
    async fn insert_first_field_key(&self, key: &NewFieldKey)
        -> Result<bool, FieldEncryptionError>;
}

#[async_trait]
impl<T: GenericClient + Send + Sync> FieldKeyStore for T {
    async fn latest_field_key(&self) -> Result<Option<StoredFieldKey>, FieldEncryptionError> {
        let row = self
            .query_opt(
                "SELECT key_version, provider_kind, algorithm, key_identifier,
                        wrapped_dek, transit_key_version
                 FROM registry_internal.registry_field_encryption_keys
                 ORDER BY key_version DESC
                 LIMIT 1",
                &[],
            )
            .await
            .map_err(|_| FieldEncryptionError::KeyStoreUnavailable)?;
        Ok(row.map(|row| StoredFieldKey {
            key_version: row.get(0),
            provider_kind: row.get(1),
            algorithm: row.get(2),
            key_identifier: row.get(3),
            wrapped_dek: row.get(4),
            transit_key_version: row.get(5),
        }))
    }

    async fn field_key_row_count(&self) -> Result<u32, FieldEncryptionError> {
        let count: i64 = self
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_field_encryption_keys",
                &[],
            )
            .await
            .map_err(|_| FieldEncryptionError::KeyStoreUnavailable)?
            .get(0);
        u32::try_from(count).map_err(|_| FieldEncryptionError::KeyStoreUnavailable)
    }

    async fn insert_first_field_key(
        &self,
        key: &NewFieldKey,
    ) -> Result<bool, FieldEncryptionError> {
        let changed = self
            .execute(
                "INSERT INTO registry_internal.registry_field_encryption_keys (
                     key_version, provider_kind, algorithm, key_identifier,
                     wrapped_dek, transit_key_version, activated_package_revision
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (key_version) DO NOTHING",
                &[
                    &key.key_version,
                    &key.provider_kind,
                    &key.algorithm,
                    &key.key_identifier,
                    &key.wrapped_dek,
                    &key.transit_key_version,
                    &key.activated_package_revision,
                ],
            )
            .await
            .map_err(|_| FieldEncryptionError::KeyStoreUnavailable)?;
        Ok(changed == 1)
    }
}

/// The active field-encryption key state of one registry.
///
/// `Debug` never renders the data key. A constructed service is always ready;
/// readiness questions live with the caller's `Option<Arc<_>>`.
pub struct FieldEncryptionService {
    registry_id: String,
    key_version: u32,
    dek: Zeroizing<[u8; 32]>,
    provider_kind: KeyProviderKind,
}

impl FieldEncryptionService {
    /// Activate key version 1 during governed package apply, or open the
    /// already-activated key on an exact-target retry.
    ///
    /// # Errors
    /// [`FieldEncryptionError`] when the provider is unreachable, the stored
    /// rows disagree with the configured provider, or the data key cannot be
    /// unwrapped or decoded. Every failure is fail-closed.
    pub async fn activate(
        provider: &FieldEncryptionProvider,
        registry_id: &str,
        activated_package_revision: &str,
        secrets: &SecretResolver,
        store: &impl FieldKeyStore,
    ) -> Result<Self, FieldEncryptionError> {
        match provider {
            FieldEncryptionProvider::Transit(config) => {
                // Phase 1 holds exactly one key row, at version 1. Zero rows
                // mean first activation; anything else fails closed before the
                // provider is reached, because the runtime below opens
                // envelopes only under the active version and a second row
                // would strand every earlier one.
                let stored = singleton_stored_key(store).await?;
                if stored
                    .as_ref()
                    .is_some_and(|stored| stored.key_version != 1)
                {
                    return Err(FieldEncryptionError::KeyStateInvalid);
                }
                let client = TransitDataKeyClient::initialize(config.clone())
                    .await
                    .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?;
                if let Some(stored) = stored {
                    let (key_version, dek) = unwrap_stored_transit_key(&client, &stored).await?;
                    verify_key_identifier(registry_id, &dek, &stored.key_identifier)?;
                    return Ok(Self::from_data_key(
                        registry_id.to_owned(),
                        key_version,
                        dek,
                        KeyProviderKind::TransitDatakey,
                    ));
                }
                let (dek, wrapped) = client
                    .generate_datakey()
                    .await
                    .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?;
                let unwrapped = client
                    .unwrap_datakey(&wrapped)
                    .await
                    .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?;
                // Verify the exact pair that will become durable. The
                // client's startup self-test exercises a separate pair.
                if dek.as_ref() != unwrapped.as_ref() {
                    return Err(FieldEncryptionError::DataKeyUnavailable);
                }
                drop(unwrapped);
                let transit_key_version = transit_wrapped_key_version(&wrapped)
                    .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?;
                let proposed = NewFieldKey {
                    key_version: 1,
                    provider_kind: TRANSIT_PROVIDER_KIND,
                    algorithm: FIELD_ENCRYPTION_ALGORITHM,
                    key_identifier: key_identifier(registry_id, &dek),
                    wrapped_dek: Some(wrapped),
                    transit_key_version: Some(
                        i32::try_from(transit_key_version)
                            .map_err(|_| FieldEncryptionError::KeyStateInvalid)?,
                    ),
                    activated_package_revision: activated_package_revision.to_owned(),
                };
                if store.insert_first_field_key(&proposed).await? {
                    return Ok(Self::from_data_key(
                        registry_id.to_owned(),
                        1,
                        dek,
                        KeyProviderKind::TransitDatakey,
                    ));
                }
                // A concurrent activation won the first write. The winner's
                // row is now authoritative, so the proposed key is discarded
                // and the stored row is unwrapped instead.
                let stored = store
                    .latest_field_key()
                    .await?
                    .ok_or(FieldEncryptionError::KeyStateInvalid)?;
                let (key_version, dek) = unwrap_stored_transit_key(&client, &stored).await?;
                verify_key_identifier(registry_id, &dek, &stored.key_identifier)?;
                Ok(Self::from_data_key(
                    registry_id.to_owned(),
                    key_version,
                    dek,
                    KeyProviderKind::TransitDatakey,
                ))
            }
            FieldEncryptionProvider::LocalFile { dek_ref } => {
                if dek_ref.provider() != SecretProvider::File {
                    return Err(FieldEncryptionError::DataKeyUnavailable);
                }
                let dek = resolve_local_dek(dek_ref, secrets)?;
                let identifier = key_identifier(registry_id, &dek);
                if let Some(stored) = singleton_stored_key(store).await? {
                    validate_local_stored_key(&stored, &identifier)?;
                } else {
                    let proposed = NewFieldKey {
                        key_version: 1,
                        provider_kind: LOCAL_FILE_PROVIDER_KIND,
                        algorithm: FIELD_ENCRYPTION_ALGORITHM,
                        key_identifier: identifier.clone(),
                        wrapped_dek: None,
                        transit_key_version: None,
                        activated_package_revision: activated_package_revision.to_owned(),
                    };
                    if !store.insert_first_field_key(&proposed).await? {
                        let stored = store
                            .latest_field_key()
                            .await?
                            .ok_or(FieldEncryptionError::KeyStateInvalid)?;
                        validate_local_stored_key(&stored, &identifier)?;
                    }
                }
                Ok(Self::from_data_key(
                    registry_id.to_owned(),
                    1,
                    dek,
                    KeyProviderKind::LocalDatakeyFile,
                ))
            }
        }
    }

    /// Open only previously activated key state. Runtime startup and
    /// diagnostics use this path, so neither can select a first custodian.
    pub async fn open_existing(
        provider: &FieldEncryptionProvider,
        registry_id: &str,
        secrets: &SecretResolver,
        store: &impl FieldKeyStore,
    ) -> Result<Self, FieldEncryptionError> {
        let stored = singleton_stored_key(store)
            .await?
            .ok_or(FieldEncryptionError::KeyStateInvalid)?;
        if stored.key_version != 1 {
            return Err(FieldEncryptionError::KeyStateInvalid);
        }
        match provider {
            FieldEncryptionProvider::Transit(config) => {
                let client = TransitDataKeyClient::initialize(config.clone())
                    .await
                    .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?;
                let (key_version, dek) = unwrap_stored_transit_key(&client, &stored).await?;
                verify_key_identifier(registry_id, &dek, &stored.key_identifier)?;
                Ok(Self::from_data_key(
                    registry_id.to_owned(),
                    key_version,
                    dek,
                    KeyProviderKind::TransitDatakey,
                ))
            }
            FieldEncryptionProvider::LocalFile { dek_ref } => {
                if dek_ref.provider() != SecretProvider::File {
                    return Err(FieldEncryptionError::DataKeyUnavailable);
                }
                let dek = resolve_local_dek(dek_ref, secrets)?;
                validate_local_stored_key(&stored, &key_identifier(registry_id, &dek))?;
                Ok(Self::from_data_key(
                    registry_id.to_owned(),
                    1,
                    dek,
                    KeyProviderKind::LocalDatakeyFile,
                ))
            }
        }
    }

    /// A random data key of its own, held only in memory. A schema test uses
    /// one for its throwaway database, so it never needs the key of a registry.
    /// The database gets no key row, and values sealed here cannot be read
    /// once the service is dropped.
    pub(crate) fn ephemeral(registry_id: String) -> Result<Self, FieldEncryptionError> {
        let mut dek = Zeroizing::new([0_u8; 32]);
        getrandom::fill(dek.as_mut_slice())
            // new-code: allow(discarded-cause): the only cause is the random source of the system
            .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?;
        Ok(Self::from_data_key(
            registry_id,
            1,
            dek,
            KeyProviderKind::LocalDatakeyFile,
        ))
    }

    /// Assemble key state from an already-resolved data key.
    pub(crate) fn from_data_key(
        registry_id: String,
        key_version: u32,
        dek: Zeroizing<[u8; 32]>,
        provider_kind: KeyProviderKind,
    ) -> Self {
        Self {
            registry_id,
            key_version,
            dek,
            provider_kind,
        }
    }

    /// The active key version, recorded in every sealed envelope.
    #[must_use]
    pub fn key_version(&self) -> u32 {
        self.key_version
    }

    /// The shared provider-kind label for posture and diagnostics.
    #[must_use]
    pub fn provider_kind(&self) -> KeyProviderKind {
        self.provider_kind
    }

    /// A constructed service is always ready to seal and open fields.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        true
    }

    /// Seal one field value into a Version 1 envelope under a fresh nonce.
    ///
    /// # Errors
    /// [`FieldCryptoError::FieldTooLarge`] when the value exceeds the field
    /// encryption size limit.
    pub fn seal(
        &self,
        entity_id: &str,
        field_id: &str,
        record_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, FieldCryptoError> {
        let key = derive_field_aead_key(&self.dek, &self.key_info(entity_id, field_id));
        seal_field(
            &key,
            &self.aad(entity_id, field_id, record_id, self.key_version),
            plaintext,
        )
    }

    /// Open one Version 1 envelope. The envelope's recorded key version is
    /// read before any authentication attempt, and anything but the active
    /// version fails closed.
    ///
    /// # Errors
    /// [`FieldCryptoError`] for any structural defect, any version other than
    /// the active one, or any tamper with the envelope.
    pub fn open(
        &self,
        entity_id: &str,
        field_id: &str,
        record_id: &str,
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, FieldCryptoError> {
        let stored_version = envelope_key_version(envelope)?;
        if stored_version != self.key_version {
            return Err(FieldCryptoError::AuthenticationFailed);
        }
        let key = derive_field_aead_key(&self.dek, &self.key_info(entity_id, field_id));
        open_field(
            &key,
            &self.aad(entity_id, field_id, record_id, stored_version),
            envelope,
        )
    }

    /// The blind index of one normalized value under this key state.
    #[must_use]
    pub fn blind_index(&self, entity_id: &str, field_id: &str, normalized: &str) -> [u8; 32] {
        let key = derive_field_index_key(&self.dek, &self.key_info(entity_id, field_id));
        blind_index_hmac(&key, normalized)
    }

    /// Apply the declared normalization steps in order. The vocabulary is the
    /// authored `NormalizationStep` list; unknown steps cannot occur.
    #[must_use]
    pub fn normalize(steps: &[NormalizationStep], value: &str) -> String {
        let mut normalized = value.to_owned();
        for step in steps {
            normalized = match step {
                NormalizationStep::Trim => normalized.trim().to_owned(),
                NormalizationStep::Uppercase => normalized.to_uppercase(),
                NormalizationStep::Lowercase => normalized.to_lowercase(),
                NormalizationStep::CollapseWhitespace => normalized
                    .split_whitespace()
                    .collect::<Vec<&str>>()
                    .join(" "),
                NormalizationStep::RemoveSeparators => normalized
                    .chars()
                    .filter(|character| !matches!(character, ' ' | '-' | '/' | '.'))
                    .collect(),
                NormalizationStep::Nfc => apply_text_step(TextStep::Nfc, &normalized),
                // Folding turns some combining marks into base letters
                // (U+0345 folds to iota), which fixes the marks' order in
                // place, so the step composes first to put canonically
                // equivalent spellings in one order. Folding can also leave a
                // sequence NFC composes (capital iota with dialytika and
                // tonos folds to a decomposed small iota), so the step closes
                // with NFC to keep one digest per spelling.
                NormalizationStep::CaseFold => apply_text_step(
                    TextStep::Nfc,
                    &apply_text_step(
                        TextStep::FullCaseFold,
                        &apply_text_step(TextStep::Nfc, &normalized),
                    ),
                ),
            };
        }
        normalized
    }

    fn key_info<'a>(&'a self, entity_id: &'a str, field_id: &'a str) -> FieldKeyInfo<'a> {
        FieldKeyInfo {
            registry_id: &self.registry_id,
            entity_id,
            field_id,
        }
    }

    fn aad<'a>(
        &'a self,
        entity_id: &'a str,
        field_id: &'a str,
        record_id: &'a str,
        key_version: u32,
    ) -> FieldAad<'a> {
        FieldAad {
            registry_id: &self.registry_id,
            entity_id,
            field_id,
            record_id,
            key_version,
        }
    }
}

/// Run one platform text step over a value. The pipeline is bounded by the
/// value's own length, and each step used here (NFC or full case folding)
/// grows text by at most three times, well inside the pipeline's eightfold
/// ceiling, so a refusal can only be a defect in the step list built here.
fn apply_text_step(step: TextStep, value: &str) -> String {
    Pipeline::new(vec![step], TransliterationTable::empty())
        .and_then(|pipeline| pipeline.apply(value, value.len()))
        .expect("an NFC or case-fold step over a bounded value is within the pipeline limits")
}

impl fmt::Debug for FieldEncryptionService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FieldEncryptionService")
            .field("key_version", &self.key_version)
            .field("provider_kind", &self.provider_kind)
            .finish_non_exhaustive()
    }
}

async fn singleton_stored_key(
    store: &impl FieldKeyStore,
) -> Result<Option<StoredFieldKey>, FieldEncryptionError> {
    match store.field_key_row_count().await? {
        0 => Ok(None),
        1 => store
            .latest_field_key()
            .await?
            .ok_or(FieldEncryptionError::KeyStateInvalid)
            .map(Some),
        _ => Err(FieldEncryptionError::KeyStateInvalid),
    }
}

fn resolve_local_dek(
    dek_ref: &SecretReference,
    secrets: &SecretResolver,
) -> Result<Zeroizing<[u8; 32]>, FieldEncryptionError> {
    let secret = secrets.resolve_reference(dek_ref)?;
    let decoded = Zeroizing::new(
        STANDARD
            .decode(secret.expose_secret().trim_ascii())
            .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?,
    );
    let dek: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?;
    Ok(Zeroizing::new(dek))
}

fn key_identifier(registry_id: &str, dek: &[u8; 32]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"breg-field-dek-identifier/v1");
    digest.update(
        u32::try_from(registry_id.len())
            .expect("registry identifiers are bounded")
            .to_be_bytes(),
    );
    digest.update(registry_id.as_bytes());
    digest.update(dek);
    format!("sha256:{}", hex::encode(digest.finalize()))
}

fn verify_key_identifier(
    registry_id: &str,
    dek: &[u8; 32],
    stored: &str,
) -> Result<(), FieldEncryptionError> {
    if stored == key_identifier(registry_id, dek) {
        Ok(())
    } else {
        Err(FieldEncryptionError::KeyStateInvalid)
    }
}

fn validate_local_stored_key(
    stored: &StoredFieldKey,
    identifier: &str,
) -> Result<(), FieldEncryptionError> {
    if stored.key_version == 1
        && stored.provider_kind == LOCAL_FILE_PROVIDER_KIND
        && stored.algorithm == FIELD_ENCRYPTION_ALGORITHM
        && stored.key_identifier == identifier
        && stored.wrapped_dek.is_none()
        && stored.transit_key_version.is_none()
    {
        Ok(())
    } else if stored.provider_kind != LOCAL_FILE_PROVIDER_KIND {
        Err(FieldEncryptionError::ProviderMismatch)
    } else {
        Err(FieldEncryptionError::KeyStateInvalid)
    }
}

/// Validate one stored Transit row and unwrap its data key.
async fn unwrap_stored_transit_key(
    client: &TransitDataKeyClient,
    stored: &StoredFieldKey,
) -> Result<(u32, Zeroizing<[u8; 32]>), FieldEncryptionError> {
    if stored.provider_kind != TRANSIT_PROVIDER_KIND
        || stored.algorithm != FIELD_ENCRYPTION_ALGORITHM
        // Phase 1: exactly version 1; multi-version support arrives with
        // rotation in Phase 2.
        || stored.key_version != 1
        || stored
            .transit_key_version
            .is_none_or(|version| version <= 0)
        || stored.wrapped_dek.as_deref().is_none_or(str::is_empty)
    {
        return Err(FieldEncryptionError::KeyStateInvalid);
    }
    let dek = client
        .unwrap_datakey(
            stored
                .wrapped_dek
                .as_deref()
                .ok_or(FieldEncryptionError::KeyStateInvalid)?,
        )
        .await
        .map_err(|_| FieldEncryptionError::DataKeyUnavailable)?;
    let key_version =
        u32::try_from(stored.key_version).map_err(|_| FieldEncryptionError::KeyStateInvalid)?;
    Ok((key_version, dek))
}

/// Convenience alias for the shared service handle type.
pub type SharedFieldEncryptionService = Arc<FieldEncryptionService>;

/// Open one stored envelope member into its JSON value at a response edge.
///
/// Row decode keeps the tagged member so journal snapshots and captured rows
/// canonicalize byte-identically; only the enumerated response edges call this.
/// A null member stays null. A member that is neither null nor the tagged
/// envelope shape, and any open failure, is a fail-closed
/// [`FieldCryptoError`] carrying no value.
pub(crate) fn open_member_value(
    service: &FieldEncryptionService,
    entity_id: &str,
    field_id: &str,
    record_id: &str,
    field_type: &FieldTypeSource,
    member: &Value,
) -> Result<Option<Value>, FieldCryptoError> {
    if member.is_null() {
        return Ok(None);
    }
    let envelope = parse_envelope_member(member).ok_or(FieldCryptoError::MalformedEnvelope)?;
    let plaintext = service.open(entity_id, field_id, record_id, &envelope)?;
    let value = match field_type {
        FieldTypeSource::Structured { .. } => serde_json::from_slice::<Value>(&plaintext)
            .map_err(|_| FieldCryptoError::MalformedEnvelope)?,
        FieldTypeSource::String { .. }
        | FieldTypeSource::Text { .. }
        | FieldTypeSource::Date
        | FieldTypeSource::Decimal { .. } => Value::String(
            String::from_utf8(plaintext.as_slice().to_vec())
                .map_err(|_| FieldCryptoError::MalformedEnvelope)?,
        ),
        // The compiler refuses encrypted storage for every other type.
        _ => return Err(FieldCryptoError::MalformedEnvelope),
    };
    Ok(Some(value))
}

/// Open every encrypted member of one caller-facing member map.
///
/// Members stay tagged until the enumerated response edges call this, so
/// stored, cached, and frozen maps never depend on decryption; opening at the
/// edge fails the whole map closed, value-free. A member key names the field's
/// active API name for row-shaped maps and the field id for retained-snapshot
/// maps. An entity without encrypted fields returns without touching key
/// state, and a map that simply omits an encrypted field leaves it omitted.
pub(crate) fn open_member_map(
    entity: &crate::model::CompiledEntity,
    record_id: &str,
    members: &mut serde_json::Map<String, Value>,
    service: &FieldEncryptionService,
    keyed_by_api_name: bool,
) -> Result<(), FieldCryptoError> {
    for field in entity
        .stored_fields
        .iter()
        .filter(|field| field.logical.encryption.is_some())
    {
        let key = if keyed_by_api_name {
            field.logical.api_name.as_str()
        } else {
            field.logical.id.as_str()
        };
        let Some(member) = members.get_mut(key) else {
            continue;
        };
        let opened = open_member_value(
            service,
            &entity.id,
            &field.logical.id,
            record_id,
            &field.logical.field_type,
            member,
        )?;
        *member = opened.unwrap_or(Value::Null);
    }
    Ok(())
}

/// The failure of opening one batch answer's sealed result members at a serve
/// edge. Value-free by construction: neither variant carries member material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BatchOpenError {
    /// Key state is absent while a result carries members that need opening.
    KeyStateUnavailable,
    /// A result lacks the record id its sealed members are bound to, or an
    /// open failed, so the answer cannot serve opened.
    OpenFailed,
}

/// Open the sealed members of one batch answer's results at a serve edge.
///
/// Fresh batch bodies, retained ingestion receipts, and their replays all
/// name each record by `recordId` beside a `domainData` member map
/// keyed by API name;
/// this is the one per-record opening for every such results array. Entities
/// without encrypted fields and results without a `domainData` map never touch
/// key state, which resolves lazily on the first map that needs opening.
/// Returns whether any map was opened, so a caller can serve unopened bytes
/// through exactly as stored.
///
/// `retirement_possible` marks a release whose stored answer was produced
/// under a package the database no longer holds active, the one situation a
/// surviving sealed envelope can be retired ciphertext rather than caller
/// data. Only such a release refuses when a member the entity would not open
/// still parses as a sealed envelope; under an unchanged binding that value
/// is plaintext the caller wrote and serves exactly as stored.
pub(crate) fn open_batch_result_members(
    entity: &crate::model::CompiledEntity,
    results: &mut [Value],
    service: Option<&FieldEncryptionService>,
    retirement_possible: bool,
) -> Result<bool, BatchOpenError> {
    let entity_opens_members = entity
        .fields
        .values()
        .any(|field| field.encryption.is_some());
    let mut opened = false;
    for item in results {
        if !entity_opens_members && !retirement_possible {
            continue;
        }
        let (record_id, _) =
            crate::batch_result::position(item).ok_or(BatchOpenError::OpenFailed)?;
        let data = item
            .pointer_mut("/record/domainData")
            .and_then(Value::as_object_mut)
            .ok_or(BatchOpenError::OpenFailed)?;
        if entity_opens_members {
            let service = service.ok_or(BatchOpenError::KeyStateUnavailable)?;
            open_member_map(entity, &record_id.to_string(), data, service, true)
                .map_err(|_| BatchOpenError::OpenFailed)?;
            opened = true;
        }
        if retirement_possible {
            // A member the entity opens itself now holds its opened
            // plaintext, so only the members the pass would leave
            // untouched can decide between caller data and ciphertext a
            // successor package retired: those fail the answer closed.
            let survives = data.iter().any(|(key, member)| {
                !opens_member_key(entity, key) && parse_envelope_member(member).is_some()
            });
            if survives {
                return Err(BatchOpenError::OpenFailed);
            }
        }
    }
    Ok(opened)
}

/// Whether one API-named member is a field the entity opens itself.
fn opens_member_key(entity: &crate::model::CompiledEntity, key: &str) -> bool {
    entity
        .stored_fields
        .iter()
        .any(|field| field.logical.encryption.is_some() && field.logical.api_name == key)
}

/// Default Transit request timeout, matching the attachment transports.
const DEFAULT_TRANSIT_TIMEOUT_MILLISECONDS: u64 = 5_000;
/// Upper bound on a configured Unix-socket path.
const MAX_UNIX_SOCKET_PATH_CHARS: usize = 4_096;

/// Raw `fieldEncryption` deployment block, absent by default.
#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RawFieldEncryptionConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<registry_platform_config::Gated<RawFieldEncryptionProvider>>,
}

/// Raw provider binding; the `type` member selects the custodian.
#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub(crate) enum RawFieldEncryptionProvider {
    Transit {
        #[cfg_attr(feature = "schema", schemars(length(min = 2, max = 4096)))]
        unix_socket_path: String,
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 256)))]
        mount: String,
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
        key_name: String,
        #[serde(default = "default_transit_timeout_milliseconds")]
        #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 30_000>")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_yaml::BoundedU64<1, 30_000>")
        )]
        attempt_timeout_milliseconds: u64,
    },
    /// Development-only custody of the data key in a local file. Use Transit in production.
    LocalFile {
        /// The data encryption key, named by a `secret:file/NAME` reference;
        /// an environment reference is refused.
        dek_ref: SecretReference,
    },
}
registry_platform_yaml::tagged_union!(RawFieldEncryptionProvider);

pub(crate) static BREG_LOCAL_KEY_CUSTODY: registry_platform_config::DevelopmentSetting =
    registry_platform_config::DevelopmentSetting {
        code: "breg.posture.local-key-custody",
        key: "provider",
        summary: "The field-encryption data key is stored in a local file",
        production: "Configure the transit provider for field encryption.",
    };

impl registry_platform_config::DevelopmentClass for RawFieldEncryptionProvider {
    const SETTINGS: &'static [&'static registry_platform_config::DevelopmentSetting] =
        &[&BREG_LOCAL_KEY_CUSTODY];

    fn development_setting(&self) -> Option<&'static registry_platform_config::DevelopmentSetting> {
        match self {
            Self::LocalFile { .. } => Some(&BREG_LOCAL_KEY_CUSTODY),
            Self::Transit { .. } => None,
        }
    }
}

#[cfg(feature = "schema")]
impl serde::Serialize for RawFieldEncryptionProvider {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        crate::contract::serialize_tagged_union(
            Self::serialize(self, serde_json::value::Serializer),
            "type",
            serializer,
        )
    }
}

fn default_transit_timeout_milliseconds() -> u64 {
    DEFAULT_TRANSIT_TIMEOUT_MILLISECONDS
}

/// Validated field-encryption deployment settings. `Debug` reveals only the
/// provider kind label.
#[derive(Clone, Default)]
pub struct FieldEncryptionConfig {
    provider: Option<FieldEncryptionProvider>,
}

/// The single reason raw field-encryption settings are refused.
#[derive(Debug, Error)]
#[error("the field encryption binding is invalid")]
pub struct InvalidFieldEncryptionConfig;

impl FieldEncryptionConfig {
    /// Validate one raw block.
    pub(crate) fn from_raw(
        raw: RawFieldEncryptionConfig,
        witness: Option<&registry_platform_config::DevelopmentWitness>,
    ) -> Result<Self, InvalidFieldEncryptionConfig> {
        let provider = raw
            .provider
            .as_ref()
            .map(|provider| provider.get(witness).cloned())
            .transpose()
            .map_err(|_| InvalidFieldEncryptionConfig)?;
        let provider = match provider {
            None => None,
            Some(RawFieldEncryptionProvider::Transit {
                unix_socket_path,
                mount,
                key_name,
                attempt_timeout_milliseconds,
            }) => {
                if unix_socket_path.len() > MAX_UNIX_SOCKET_PATH_CHARS {
                    return Err(InvalidFieldEncryptionConfig);
                }
                Some(FieldEncryptionProvider::Transit(
                    TransitDataKeyConfig::new(
                        unix_socket_path,
                        mount,
                        key_name,
                        Duration::from_millis(attempt_timeout_milliseconds),
                    )
                    .map_err(|_| InvalidFieldEncryptionConfig)?,
                ))
            }
            Some(RawFieldEncryptionProvider::LocalFile { dek_ref }) => {
                if dek_ref.provider() != SecretProvider::File {
                    return Err(InvalidFieldEncryptionConfig);
                }
                Some(FieldEncryptionProvider::LocalFile { dek_ref })
            }
        };
        Ok(Self { provider })
    }

    /// The configured provider, when field encryption is configured at all.
    #[must_use]
    pub fn provider(&self) -> Option<&FieldEncryptionProvider> {
        self.provider.as_ref()
    }
}

impl fmt::Debug for FieldEncryptionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match &self.provider {
            None => "none",
            Some(FieldEncryptionProvider::Transit(_)) => TRANSIT_PROVIDER_KIND,
            Some(FieldEncryptionProvider::LocalFile { .. }) => LOCAL_FILE_PROVIDER_KIND,
        };
        write!(formatter, "FieldEncryptionConfig({label})")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::contract::NormalizationStep as Step;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Mutex;
    use tempfile::TempDir;

    const REGISTRY_ID: &str = "example-licensing";
    const ENTITY_ID: &str = "professional_licence";
    const FIELD_ID: &str = "holder_name";
    const RECORD_ID: &str = "rec-000042";
    const DEK: [u8; 32] = [0x5A; 32];

    fn service(key_version: u32) -> FieldEncryptionService {
        FieldEncryptionService::from_data_key(
            REGISTRY_ID.to_owned(),
            key_version,
            Zeroizing::new(DEK),
            KeyProviderKind::TransitDatakey,
        )
    }

    /// In-memory key store for activation logic that must not touch
    /// PostgreSQL.
    struct MemoryKeyStore {
        rows: Mutex<Vec<StoredFieldKey>>,
    }

    impl MemoryKeyStore {
        fn new(rows: Vec<StoredFieldKey>) -> Self {
            Self {
                rows: Mutex::new(rows),
            }
        }
    }

    #[async_trait]
    impl FieldKeyStore for MemoryKeyStore {
        async fn latest_field_key(&self) -> Result<Option<StoredFieldKey>, FieldEncryptionError> {
            Ok(self
                .rows
                .lock()
                .expect("test key store locks")
                .last()
                .cloned())
        }

        async fn field_key_row_count(&self) -> Result<u32, FieldEncryptionError> {
            Ok(
                u32::try_from(self.rows.lock().expect("test key store locks").len())
                    .expect("test rows fit a u32"),
            )
        }

        async fn insert_first_field_key(
            &self,
            key: &NewFieldKey,
        ) -> Result<bool, FieldEncryptionError> {
            let mut rows = self.rows.lock().expect("test key store locks");
            if rows.iter().any(|row| row.key_version == key.key_version) {
                return Ok(false);
            }
            rows.push(StoredFieldKey {
                key_version: key.key_version,
                provider_kind: key.provider_kind.to_owned(),
                algorithm: key.algorithm.to_owned(),
                key_identifier: key.key_identifier.clone(),
                wrapped_dek: key.wrapped_dek.clone(),
                transit_key_version: key.transit_key_version,
            });
            Ok(true)
        }
    }

    fn stored_row(key_version: i32, provider_kind: &str) -> StoredFieldKey {
        StoredFieldKey {
            key_version,
            provider_kind: provider_kind.to_owned(),
            algorithm: FIELD_ENCRYPTION_ALGORITHM.to_owned(),
            key_identifier: key_identifier(REGISTRY_ID, &DEK),
            wrapped_dek: Some(String::new()),
            transit_key_version: Some(3),
        }
    }

    #[test]
    fn normalize_composes_declared_steps_in_order() {
        use Step::*;
        assert_eq!(
            FieldEncryptionService::normalize(&[Trim, Uppercase], "  ada lovelace  "),
            "ADA LOVELACE"
        );
        assert_eq!(
            FieldEncryptionService::normalize(&[CollapseWhitespace], " Ada\tlovelace \n  Jr. "),
            "Ada lovelace Jr."
        );
        assert_eq!(
            FieldEncryptionService::normalize(&[RemoveSeparators], "123 456-789/0.1"),
            "12345678901"
        );
        assert_eq!(
            FieldEncryptionService::normalize(
                &[Lowercase, CollapseWhitespace, RemoveSeparators, Trim],
                " A-B C D "
            ),
            "abcd"
        );
        assert_eq!(
            FieldEncryptionService::normalize(&[], " Ada Lovelace "),
            " Ada Lovelace "
        );
    }

    /// Every existing step's exact output, including the Unicode cases where
    /// the standard-library mapping and the platform text pipeline differ. A
    /// stored blind index is an HMAC of these strings, so a change to any
    /// line below orphans every index written under the step.
    #[test]
    fn existing_steps_keep_their_exact_output() {
        use Step::*;
        let vectors: &[(&[Step], &str, &str)] = &[
            (&[Trim], "  Ada \t", "Ada"),
            // Trim removes every Unicode White_Space character at the ends
            // and nothing else: U+00A0 and U+3000 go, U+200B stays.
            (&[Trim], "\u{a0}\u{3000}Ada\u{3000}\u{a0}", "Ada"),
            (&[Trim], "\u{200b}Ada\u{200b}", "\u{200b}Ada\u{200b}"),
            (&[Uppercase], "stra\u{df}e", "STRASSE"),
            (&[Uppercase], "\u{1e9e}", "\u{1e9e}"),
            (&[Uppercase], "\u{fb03}", "FFI"),
            (&[Uppercase], "i\u{307}", "I\u{307}"),
            (&[Uppercase], "\u{131}", "I"),
            (&[Uppercase], "\u{3c3}\u{3c2}", "\u{3a3}\u{3a3}"),
            (&[Lowercase], "STRA\u{df}E", "stra\u{df}e"),
            (&[Lowercase], "\u{1e9e}", "\u{df}"),
            (&[Lowercase], "\u{130}", "i\u{307}"),
            (&[Lowercase], "\u{391}\u{3a3}", "\u{3b1}\u{3c2}"),
            (&[Lowercase], "\u{3a3}", "\u{3c3}"),
            (&[Lowercase], "E\u{301}", "e\u{301}"),
            (&[Lowercase], "\u{c9}", "\u{e9}"),
            // Collapse splits on White_Space and rejoins with one space, so
            // it also trims.
            (&[CollapseWhitespace], " a \t\n b\u{a0}\u{a0}c ", "a b c"),
            (&[CollapseWhitespace], "a\u{200b}b", "a\u{200b}b"),
            (&[CollapseWhitespace], "", ""),
            (&[CollapseWhitespace], " \t ", ""),
            // Separators are exactly space, hyphen, slash, and dot.
            (&[RemoveSeparators], "a b-c/d.e", "abcde"),
            (
                &[RemoveSeparators],
                "a\u{a0}b\u{2010}c\u{2013}d\u{2215}e\u{b7}f",
                "a\u{a0}b\u{2010}c\u{2013}d\u{2215}e\u{b7}f",
            ),
            (&[RemoveSeparators], "a\tb\n", "a\tb\n"),
            // Composition runs in declared order.
            (&[Uppercase, Lowercase], "stra\u{df}e", "strasse"),
            (&[Lowercase, Uppercase], "stra\u{df}e", "STRASSE"),
            (&[RemoveSeparators, Trim], " a-b ", "ab"),
            (&[Trim, RemoveSeparators], " a-b ", "ab"),
        ];
        for (steps, input, expected) in vectors {
            assert_eq!(
                FieldEncryptionService::normalize(steps, input),
                *expected,
                "{steps:?} over {input:?}"
            );
        }
    }

    /// Documents the defect the Unicode steps close: under the steps that
    /// existed first, a name typed precomposed and decomposed, or with a
    /// sharp s and with `ss`, normalizes to different strings and so gets
    /// different blind indexes.
    #[test]
    fn existing_steps_leave_unicode_equivalent_spellings_apart() {
        use Step::*;
        let steps: &[&[Step]] = &[
            &[],
            &[Trim, Uppercase],
            &[Trim, Lowercase],
            &[Trim, CollapseWhitespace, Lowercase],
        ];
        for steps in steps {
            let normalize = |input| FieldEncryptionService::normalize(steps, input);
            assert_ne!(
                normalize("Jos\u{e9}"),
                normalize("Jose\u{301}"),
                "{steps:?}"
            );
        }
        let lowercase = |input| FieldEncryptionService::normalize(&[Lowercase], input);
        assert_ne!(lowercase("Stra\u{df}e"), lowercase("Strasse"));
    }

    #[test]
    fn unicode_steps_give_equivalent_spellings_one_blind_index() {
        use Step::*;
        let service = service(7);
        let index = |steps: &[Step], input: &str| {
            service.blind_index(
                ENTITY_ID,
                FIELD_ID,
                &FieldEncryptionService::normalize(steps, input),
            )
        };
        let steps = [Trim, Nfc, CaseFold];
        // Precomposed and decomposed spellings of one name.
        assert_eq!(
            index(&steps, "Jos\u{e9} Mu\u{f1}oz"),
            index(&steps, "Jose\u{301} Mun\u{303}oz")
        );
        // Sharp s, capital sharp s, and `ss`.
        let sharp = index(&steps, "Stra\u{df}e");
        assert_eq!(sharp, index(&steps, "STRA\u{1e9e}E"));
        assert_eq!(sharp, index(&steps, "strasse"));
        assert_eq!(sharp, index(&steps, "  Strasse"));
        // Two canonically equivalent orders of one letter's marks. U+0345
        // folds to a base iota, so folding before canonical ordering would
        // fix each order in place and give two digests; `case-fold` alone
        // must match them, as it does after `nfc`.
        for steps in [&[CaseFold][..], &[Nfc, CaseFold]] {
            assert_eq!(
                index(steps, "\u{3b1}\u{301}\u{345}"),
                index(steps, "\u{3b1}\u{345}\u{301}"),
                "{steps:?}"
            );
        }
        // Different names stay different.
        assert_ne!(sharp, index(&steps, "Strase"));
        assert_ne!(
            index(&steps, "Jos\u{e9}"),
            index(&steps, "Jose"),
            "no accent stripping"
        );
        // Without the Unicode steps the same spellings split, which is the
        // defect the steps close.
        assert_ne!(
            index(&[Trim, Lowercase], "Jos\u{e9}"),
            index(&[Trim, Lowercase], "Jose\u{301}")
        );
    }

    #[test]
    fn case_fold_closes_with_nfc_so_folded_spellings_match() {
        use Step::*;
        let normalize = |steps: &[Step], input| FieldEncryptionService::normalize(steps, input);
        // Folding a capital Greek letter with dialytika leaves a sequence NFC
        // would compose; without the closing NFC these spellings of one
        // letter keep different digests.
        for (left, right) in [
            ("\u{3aa}\u{301}", "\u{390}"),
            ("\u{3ab}\u{301}", "\u{3b0}"),
            ("\u{399}\u{308}\u{301}", "\u{390}"),
        ] {
            assert_eq!(
                normalize(&[Nfc, CaseFold], left),
                normalize(&[Nfc, CaseFold], right),
                "{left:?} and {right:?}"
            );
        }
        assert_eq!(normalize(&[CaseFold], "\u{3aa}\u{301}"), "\u{390}");
    }

    /// Golden outputs of the name-lookup list `[nfc, case-fold]`. A stored
    /// blind index is the HMAC of exactly this string, so any change here,
    /// from a code edit or a Unicode data upgrade, changes stored digests and
    /// needs a reviewed re-index.
    #[test]
    fn name_lookup_normalization_has_golden_outputs() {
        use Step::*;
        let golden: &[(&str, &str)] = &[
            // Greek capitals whose fold decomposes, and their spellings.
            ("\u{3aa}\u{301}", "\u{390}"),
            ("\u{399}\u{308}\u{301}", "\u{390}"),
            ("\u{3b9}\u{308}\u{301}", "\u{390}"),
            ("\u{390}", "\u{390}"),
            ("\u{3ab}\u{301}", "\u{3b0}"),
            ("\u{3c5}\u{308}\u{301}", "\u{3b0}"),
            ("\u{3b0}", "\u{3b0}"),
            // Sharp s, its capital, and its expansion.
            ("\u{df}", "ss"),
            ("\u{1e9e}", "ss"),
            ("Stra\u{df}e", "strasse"),
            ("STRASSE", "strasse"),
            // Decomposed (NFD) forms and their composed spellings.
            ("e\u{301}", "\u{e9}"),
            ("E\u{301}", "\u{e9}"),
            ("\u{c9}", "\u{e9}"),
            ("Zoe\u{308}", "zo\u{eb}"),
            ("A\u{30a}", "\u{e5}"),
            ("\u{212b}", "\u{e5}"),
            ("\u{1100}\u{1161}", "\u{ac00}"),
        ];
        for (input, expected) in golden {
            assert_eq!(
                FieldEncryptionService::normalize(&[Nfc, CaseFold], input),
                *expected,
                "{input:?}"
            );
        }
    }

    /// Stored `nfc` and `case-fold` digests are HMACs of text whose bytes
    /// follow the Unicode data the platform text crate carries, and a
    /// compiled blind index does not record that version, so a data bump
    /// would change stored digests with no re-index to follow.
    #[test]
    fn blind_index_unicode_data_version_is_pinned() {
        assert_eq!(
            registry_platform_text::UNICODE_DATA_VERSION,
            "icu4x~2.2.0/unicode-17.0",
            "a Unicode data version bump changes stored blind-index digests for `nfc` and \
             `case-fold` lookups and needs a re-index path before it lands"
        );
    }

    #[test]
    fn unicode_steps_have_exact_outputs() {
        use Step::*;
        let vectors: &[(&[Step], &str, &str)] = &[
            (&[Nfc], "e\u{301}", "\u{e9}"),
            (&[Nfc], "\u{e9}", "\u{e9}"),
            (&[Nfc], "\u{1100}\u{1161}", "\u{ac00}"),
            // NFC composes; it does not apply compatibility mappings.
            (&[Nfc], "\u{fb01}", "\u{fb01}"),
            (&[Nfc], "\u{212b}", "\u{c5}"),
            (&[CaseFold], "Stra\u{df}e", "strasse"),
            (&[CaseFold], "\u{1e9e}", "ss"),
            (&[CaseFold], "\u{fb03}", "ffi"),
            (&[CaseFold], "\u{3c2}", "\u{3c3}"),
            // No locale tailoring: the Turkish dotted capital folds to `i`
            // plus a combining dot, and the dotless small `\u{131}` is kept.
            (&[CaseFold], "\u{130}", "i\u{307}"),
            (&[CaseFold], "\u{131}", "\u{131}"),
            (&[CaseFold], "I", "i"),
            (&[Nfc, CaseFold], "E\u{301}", "\u{e9}"),
            (&[CaseFold, Nfc], "E\u{301}", "\u{e9}"),
            (&[], "E\u{301}", "E\u{301}"),
        ];
        for (steps, input, expected) in vectors {
            assert_eq!(
                FieldEncryptionService::normalize(steps, input),
                *expected,
                "{steps:?} over {input:?}"
            );
        }
    }

    #[test]
    fn unicode_steps_accept_the_worst_case_growth_and_the_empty_value() {
        use Step::*;
        // U+0390 folds to three characters, the largest expansion per byte
        // of input that full case folding performs; the closing NFC
        // composes them back.
        let input = "\u{390}".repeat(1024);
        assert_eq!(
            FieldEncryptionService::normalize(&[CaseFold], &input),
            "\u{390}".repeat(1024)
        );
        // U+1D160 is excluded from composition and decomposes to three
        // characters, the largest expansion per byte that NFC performs.
        let input = "\u{1d160}".repeat(1024);
        assert_eq!(
            FieldEncryptionService::normalize(&[Nfc, CaseFold], &input),
            "\u{1d158}\u{1d165}\u{1d16e}".repeat(1024)
        );
        assert_eq!(FieldEncryptionService::normalize(&[Nfc, CaseFold], ""), "");
    }

    #[test]
    fn seal_open_and_blind_index_round_trip_under_the_active_version() {
        let service = service(7);
        assert_eq!(service.key_version(), 7);
        assert_eq!(service.provider_kind(), KeyProviderKind::TransitDatakey);
        assert!(service.is_ready());
        let envelope = service
            .seal(ENTITY_ID, FIELD_ID, RECORD_ID, b"restricted holder name")
            .expect("field seals");
        let opened = service
            .open(ENTITY_ID, FIELD_ID, RECORD_ID, &envelope)
            .expect("field opens");
        assert_eq!(opened.as_slice(), b"restricted holder name");
        let normalized =
            FieldEncryptionService::normalize(&[Step::Trim, Step::Uppercase], " Ada Lovelace ");
        let index = service.blind_index(ENTITY_ID, FIELD_ID, &normalized);
        assert_eq!(index.len(), 32);
        assert_eq!(
            index,
            service.blind_index(ENTITY_ID, FIELD_ID, "ADA LOVELACE")
        );
        assert_ne!(
            index,
            service.blind_index("other_entity", FIELD_ID, "ADA LOVELACE")
        );
    }

    #[test]
    fn open_fails_closed_on_any_other_key_version() {
        let sealing = service(2);
        let envelope = sealing
            .seal(ENTITY_ID, FIELD_ID, RECORD_ID, b"restricted holder name")
            .expect("field seals");
        assert_eq!(
            sealing
                .open(ENTITY_ID, FIELD_ID, RECORD_ID, &envelope)
                .expect("field opens")
                .as_slice(),
            b"restricted holder name"
        );
        let rotated = service(3);
        assert_eq!(
            rotated.open(ENTITY_ID, FIELD_ID, RECORD_ID, &envelope),
            Err(FieldCryptoError::AuthenticationFailed)
        );
        // The wrong record id or field also fails closed.
        assert_eq!(
            sealing.open(ENTITY_ID, FIELD_ID, "rec-000043", &envelope),
            Err(FieldCryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn debug_never_renders_the_data_key() {
        let rendered = format!("{:?}", service(1));
        assert!(rendered.contains("key_version"), "{rendered}");
        assert!(!rendered.contains("Zz"), "no data-key bytes in {rendered}");
    }

    fn secret_root() -> TempDir {
        let root = tempfile::tempdir().expect("secret root creates");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
            .expect("secret root is owner-only");
        root
    }

    fn write_local_dek(root: &std::path::Path, contents: &[u8]) -> SecretReference {
        let path = root.join("breg-field-dek");
        fs::write(&path, contents).expect("data key file writes");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("data key file is owner-only");
        SecretReference::parse("secret:file/breg-field-dek").expect("fixture reference parses")
    }

    #[tokio::test]
    async fn local_file_provider_activates_bound_version_one() {
        let root = secret_root();
        let dek_ref = write_local_dek(
            root.path(),
            format!("{}\n", STANDARD.encode(DEK)).as_bytes(),
        );
        let secrets = SecretResolver::new([SecretProvider::File], root.path())
            .expect("fixture resolver builds");
        let store = MemoryKeyStore::new(Vec::new());
        let service = FieldEncryptionService::activate(
            &FieldEncryptionProvider::LocalFile { dek_ref },
            REGISTRY_ID,
            "sha256:fixture",
            &secrets,
            &store,
        )
        .await
        .expect("local file activates");
        assert_eq!(store.field_key_row_count().await.unwrap(), 1);
        assert_eq!(service.key_version(), 1);
        assert_eq!(service.provider_kind(), KeyProviderKind::LocalDatakeyFile);
        let envelope = service
            .seal(ENTITY_ID, FIELD_ID, RECORD_ID, b"restricted holder name")
            .expect("field seals");
        assert_eq!(
            service
                .open(ENTITY_ID, FIELD_ID, RECORD_ID, &envelope)
                .expect("field opens")
                .as_slice(),
            b"restricted holder name"
        );
    }

    #[tokio::test]
    async fn local_file_provider_refuses_wrong_lengths_and_existing_rows() {
        let root = secret_root();
        let secrets = SecretResolver::new([SecretProvider::File], root.path())
            .expect("fixture resolver builds");
        for contents in [
            STANDARD.encode([0x41; 31]),
            STANDARD.encode([0x41; 33]),
            "not base64!".to_owned(),
        ] {
            let dek_ref = write_local_dek(root.path(), contents.as_bytes());
            let result = FieldEncryptionService::activate(
                &FieldEncryptionProvider::LocalFile { dek_ref },
                REGISTRY_ID,
                "sha256:fixture",
                &secrets,
                &MemoryKeyStore::new(Vec::new()),
            )
            .await;
            assert!(
                matches!(result, Err(FieldEncryptionError::DataKeyUnavailable)),
                "a malformed data-key file must never activate"
            );
        }
        let dek_ref = write_local_dek(root.path(), STANDARD.encode(DEK).as_bytes());
        let conflicting = MemoryKeyStore::new(vec![stored_row(1, TRANSIT_PROVIDER_KIND)]);
        let result = FieldEncryptionService::activate(
            &FieldEncryptionProvider::LocalFile { dek_ref },
            REGISTRY_ID,
            "sha256:fixture",
            &secrets,
            &conflicting,
        )
        .await;
        assert!(
            matches!(result, Err(FieldEncryptionError::ProviderMismatch)),
            "stored key rows from another provider must block local-file activation"
        );
    }

    #[tokio::test]
    async fn local_file_provider_binds_restart_to_the_activated_key() {
        let root = secret_root();
        let dek_ref = write_local_dek(root.path(), STANDARD.encode(DEK).as_bytes());
        let secrets = SecretResolver::new([SecretProvider::File], root.path())
            .expect("fixture resolver builds");
        let store = MemoryKeyStore::new(Vec::new());

        FieldEncryptionService::activate(
            &FieldEncryptionProvider::LocalFile {
                dek_ref: dek_ref.clone(),
            },
            REGISTRY_ID,
            "sha256:fixture",
            &secrets,
            &store,
        )
        .await
        .expect("governed apply activates the local key identifier");
        FieldEncryptionService::open_existing(
            &FieldEncryptionProvider::LocalFile {
                dek_ref: dek_ref.clone(),
            },
            REGISTRY_ID,
            &secrets,
            &store,
        )
        .await
        .expect("the unchanged key opens on restart");

        write_local_dek(root.path(), STANDARD.encode([0x6B; 32]).as_bytes());
        let result = FieldEncryptionService::open_existing(
            &FieldEncryptionProvider::LocalFile { dek_ref },
            REGISTRY_ID,
            &secrets,
            &store,
        )
        .await;
        assert!(matches!(result, Err(FieldEncryptionError::KeyStateInvalid)));
    }

    /// A Transit binding whose socket is never reached: the refusals below
    /// fail closed on the stored rows before the provider is contacted.
    fn transit_provider_config() -> FieldEncryptionProvider {
        FieldEncryptionProvider::Transit(
            TransitDataKeyConfig::new(
                "/nonexistent/transit-proxy.sock",
                "transit",
                "breg-field-dek",
                Duration::from_millis(1),
            )
            .expect("fixture config builds"),
        )
    }

    #[tokio::test]
    async fn transit_activation_refuses_more_than_one_key_row() {
        let root = secret_root();
        let secrets = SecretResolver::new([SecretProvider::File], root.path())
            .expect("fixture resolver builds");
        let conflicting = MemoryKeyStore::new(vec![
            stored_row(1, TRANSIT_PROVIDER_KIND),
            stored_row(2, TRANSIT_PROVIDER_KIND),
        ]);
        let result = FieldEncryptionService::activate(
            &transit_provider_config(),
            REGISTRY_ID,
            "sha256:fixture",
            &secrets,
            &conflicting,
        )
        .await;
        assert!(
            matches!(result, Err(FieldEncryptionError::KeyStateInvalid)),
            "a second key row must never activate"
        );
    }

    #[tokio::test]
    async fn transit_activation_refuses_a_row_from_another_version() {
        let root = secret_root();
        let secrets = SecretResolver::new([SecretProvider::File], root.path())
            .expect("fixture resolver builds");
        let conflicting = MemoryKeyStore::new(vec![stored_row(2, TRANSIT_PROVIDER_KIND)]);
        let result = FieldEncryptionService::activate(
            &transit_provider_config(),
            REGISTRY_ID,
            "sha256:fixture",
            &secrets,
            &conflicting,
        )
        .await;
        assert!(
            matches!(result, Err(FieldEncryptionError::KeyStateInvalid)),
            "a key row from any version but the first must never activate"
        );
    }
}
