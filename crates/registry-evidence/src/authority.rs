//! Separately governed target authority with one durable activation commit.
//!
//! A running process captures one validated snapshot. Activating another
//! snapshot prepares the next controlled restart; it never changes in-flight
//! authority or bypasses live authenticated task-grant checks.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use registry_platform_config::{is_sha256_label, sha256_uri};
use registry_platform_crypto::{canonicalize_json, domain_separated_sha256};
use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::audit::{
    ActivationOutcome, ActivationRequestRecord, EvidenceAuditError, EvidenceAuditLog,
};
use crate::config::{AuthorityProfile, EvidenceConfig, OrderedMap};

pub const AUTHORITY_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/compiled-target-authority/v1alpha1";
pub const AUTHORITY_KIND: &str = "EvidenceCompiledTargetAuthority";
pub const AUTHORITY_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: AUTHORITY_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(AUTHORITY_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};
const STATE_API_VERSION: &str = "id.registrystack.org/formats/evidence/authority-state/v1alpha1";
const STATE_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "EvidenceAuthorityState",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(STATE_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};
const REVISION_DOMAIN: &[u8] = b"registry.evidence.target-authority/v1\0";
const STATE_FILE: &str = "authority-state.json";
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ACTIVATIONS: usize = 4096;

/// The same complete authority model is compiled for local and production
/// targets. Definition references in this compiled document are Requirement
/// URIs; the authoring compiler resolves local definition names once.
#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityDocument {
    pub target: String,
    pub project: String,
    pub access_profiles: OrderedMap<AuthorityProfile>,
    /// Experimental (`v1alpha1`). Opens one definition as an unauthenticated
    /// public check. Omitted when absent so a document without it keeps its
    /// existing revision and effective grant digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_check: Option<AuthorityPublicCheck>,
}

/// The compiled public-check activation: the Requirement URI the authority
/// opens as a public check.
#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityPublicCheck {
    pub requirement: String,
}

#[derive(Debug, Error)]
pub enum AuthorityError {
    #[error("{}", .0.render_human())]
    Refused(Box<registry_platform_yaml::Report>),
    #[error("target authority is unavailable; activate a valid authority document before startup")]
    Unavailable,
    #[error("target authority document is invalid; check its envelope and complete grant tuples")]
    InvalidDocument,
    #[error("target authority exceeds a package ceiling or names another project")]
    OutsideCeiling,
    #[error("target authority activates a public check for a requirement that does not declare publicCheck")]
    PublicCheckUndeclared,
    /// The cause is the fixed, value-free rule the authority path breaks.
    #[error("target authority does not fit a source route's inputs: {0}")]
    SourceRouteInputs(&'static str),
    #[error("target authority activation is not for this package and target; activate it again for the selected package")]
    BindingMismatch,
    #[error("target authority storage is invalid; use an owned directory with no group or world write access")]
    UnsafeStorage,
    #[error("target authority activation could not be committed durably; inspect the active revision before retrying")]
    CommitFailed,
    #[error("target authority activation durability is unfinished; the active revision may have changed; inspect authority history and retry the same document to complete the durability check")]
    CommitUnfinished,
    #[error("target authority activation history reached its storage bound")]
    HistoryFull,
    #[error("target authority revision {revision} is already active for this package as sequence {sequence}; nothing needs activating")]
    AlreadyActive { revision: String, sequence: u64 },
    #[error("operator reference must be 1 to 256 bytes with no control characters")]
    InvalidOperatorReference,
}

/// A refused, failed, unfinished, or unaudited `evidence authority activate`.
#[derive(Debug, Error)]
pub enum ActivationError {
    #[error(transparent)]
    Authority(#[from] AuthorityError),
    /// The audit destination refused the `request` entry, so the activation
    /// never took the authority lock and nothing changed.
    #[error("the audit destination did not accept the activation's request entry")]
    RequestUnaudited(#[source] EvidenceAuditError),
    /// The activation did not acknowledge a durable commit, and the audit
    /// destination also refused the response. The cause distinguishes a
    /// refusal or failure from unfinished durability.
    #[error("{cause}; the audit destination also did not accept the activation's response entry")]
    ResponseUnaudited { cause: AuthorityError },
    /// The activation committed, but the audit destination did not accept its
    /// `response` entry. This is never a failed activation.
    #[error(
        "target authority revision {revision} ({digest}) is active as sequence {sequence}, but the audit destination did not accept the activation's response entry; restore the audit destination, then confirm the activation with `evidence authority history --runtime-config FILE`"
    )]
    AppliedUnaudited {
        revision: String,
        digest: String,
        sequence: u64,
    },
}

impl AuthorityDocument {
    pub fn parse(file: &str, bytes: &[u8]) -> Result<Self, AuthorityError> {
        Reader::new(file)
            .decode::<Self>(bytes, &Expect::one(&AUTHORITY_FORMAT))
            .map(|decoded| decoded.value)
            .map_err(|report| AuthorityError::Refused(Box::new(report)))
    }

    pub fn validate_for(
        &self,
        target: &str,
        config: &EvidenceConfig,
    ) -> Result<(), AuthorityError> {
        if !local_id(&self.target)
            || !local_id(&self.project)
            || self.target != target
            || config.project.as_deref() != Some(self.project.as_str())
        {
            return Err(AuthorityError::BindingMismatch);
        }
        // Absence must never turn a portable definition into an unrestricted
        // target grant. The normalized compiler declares every dimension.
        if config.requirements.iter().any(|definition| {
            definition.grant_ceiling.is_none() || definition.representations.is_none()
        }) {
            return Err(AuthorityError::OutsideCeiling);
        }
        if let Some(activation) = &self.public_check {
            if !config.requirements.iter().any(|definition| {
                definition.id == activation.requirement && definition.public_check.is_some()
            }) {
                return Err(AuthorityError::PublicCheckUndeclared);
            }
        }
        let mut effective = config.clone();
        self.apply_to(&mut effective);
        effective
            .validate()
            .map_err(|_| AuthorityError::OutsideCeiling)
    }

    /// Install this authority's grants and public-check activation on an
    /// effective configuration.
    pub fn apply_to(&self, config: &mut EvidenceConfig) {
        config.authority_profiles = self.access_profiles.clone();
        config.public_check_requirement = self
            .public_check
            .as_ref()
            .map(|activation| activation.requirement.clone());
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityActivation {
    pub sequence: u64,
    pub package_digest: String,
    pub authority_revision: String,
    pub authority_digest: String,
    pub activated_at: String,
    pub document: AuthorityDocument,
}

#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthorityState {
    activations: Vec<AuthorityActivation>,
}

/// A validated immutable copy, retained for the complete process lifetime.
#[derive(Debug, Clone)]
pub struct AuthoritySnapshot {
    active: AuthorityActivation,
}

impl AuthoritySnapshot {
    pub fn revision(&self) -> &str {
        &self.active.authority_revision
    }
    pub fn digest(&self) -> &str {
        &self.active.authority_digest
    }
    pub fn sequence(&self) -> u64 {
        self.active.sequence
    }
    pub fn profiles(&self) -> &OrderedMap<AuthorityProfile> {
        &self.active.document.access_profiles
    }

    /// Install the snapshot's grants and public-check activation on an
    /// effective configuration.
    pub fn apply_to(&self, config: &mut EvidenceConfig) {
        self.active.document.apply_to(config);
    }

    pub fn effective_grant_digest(
        &self,
        config: &EvidenceConfig,
    ) -> Result<String, AuthorityError> {
        let ceilings = config
            .requirements
            .iter()
            .map(|definition| {
                serde_json::json!({
                    "requirement": definition.id,
                    "grantCeiling": definition.grant_ceiling,
                    "purposes": definition.purposes,
                    "subjects": definition.subject_roles,
                    "representations": definition.representations,
                    "subjectBinding": definition.subject_binding_mode(),
                })
            })
            .collect::<Vec<_>>();
        let mut grants = serde_json::json!({"ceilings":ceilings,"accessProfiles":self.profiles()});
        if let Some(activation) = &self.active.document.public_check {
            grants["publicCheck"] = serde_json::json!(activation);
        }
        digest_value(&grants)
    }
}

fn local_id(value: &str) -> bool {
    registry_platform_yaml::LocalId::new(value).is_ok()
}

fn digest_value(value: &serde_json::Value) -> Result<String, AuthorityError> {
    canonicalize_json(value)
        .map(|bytes| sha256_uri(&bytes))
        .map_err(|_| AuthorityError::InvalidDocument)
}

fn document_identity(document: &AuthorityDocument) -> Result<(String, String), AuthorityError> {
    let value = serde_json::to_value(document).map_err(|_| AuthorityError::InvalidDocument)?;
    let bytes = canonicalize_json(&value).map_err(|_| AuthorityError::InvalidDocument)?;
    let revision = domain_separated_sha256(REVISION_DOMAIN, &bytes);
    let mut label = String::from("sha256:");
    for byte in revision {
        use std::fmt::Write as _;
        let _ = write!(label, "{byte:02x}");
    }
    Ok((label, sha256_uri(&bytes)))
}

fn check_root(root: &Path) -> Result<File, AuthorityError> {
    if !root.is_absolute() {
        return Err(AuthorityError::UnsafeStorage);
    }
    let metadata = fs::symlink_metadata(root).map_err(|_| AuthorityError::Unavailable)?;
    if !metadata.is_dir()
        || metadata.permissions().mode() & 0o022 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(AuthorityError::UnsafeStorage);
    }
    File::open(root).map_err(|_| AuthorityError::UnsafeStorage)
}

fn read_state(root: &Path) -> Result<AuthorityState, AuthorityError> {
    let mut file = crate::bundle::open_no_follow(&root.join(STATE_FILE))
        .map_err(|_| AuthorityError::Unavailable)?;
    let metadata = file.metadata().map_err(|_| AuthorityError::Unavailable)?;
    if !metadata.is_file()
        || metadata.len() > MAX_STATE_BYTES
        || metadata.permissions().mode() & 0o022 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(AuthorityError::UnsafeStorage);
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| AuthorityError::Unavailable)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(AuthorityError::HistoryFull);
    }
    // The shared YAML reader enforces duplicate-member rejection, the closed
    // generated envelope and the same limits as every read-back format.
    let state = Reader::new(STATE_FILE)
        .decode::<AuthorityState>(&bytes, &Expect::one(&STATE_FORMAT))
        .map_err(|_| AuthorityError::InvalidDocument)?
        .value;
    if state.activations.is_empty() || state.activations.len() > MAX_ACTIVATIONS {
        return Err(AuthorityError::InvalidDocument);
    }
    for (index, activation) in state.activations.iter().enumerate() {
        let (revision, digest) = document_identity(&activation.document)?;
        if activation.sequence != index as u64 + 1
            || activation.authority_revision != revision
            || activation.authority_digest != digest
            || !is_sha256_label(&activation.package_digest)
            || chrono::DateTime::parse_from_rfc3339(&activation.activated_at).is_err()
        {
            return Err(AuthorityError::InvalidDocument);
        }
    }
    Ok(state)
}

/// Validate one already-read activation against the configured target, package
/// ceilings, and verified package digest.
pub(crate) fn bind_activation(
    active: AuthorityActivation,
    target: &str,
    config: &EvidenceConfig,
    package_digest: &str,
) -> Result<AuthoritySnapshot, AuthorityError> {
    if active.package_digest != package_digest {
        return Err(AuthorityError::BindingMismatch);
    }
    active.document.validate_for(target, config)?;
    Ok(AuthoritySnapshot { active })
}

/// Capture and validate the active snapshot before any identity credentials or
/// source effects. A running process does not reread this mutable store.
pub fn load(
    root: &Path,
    target: &str,
    config: &EvidenceConfig,
    package_digest: &str,
) -> Result<AuthoritySnapshot, AuthorityError> {
    let active = history(root)?.pop().ok_or(AuthorityError::Unavailable)?;
    bind_activation(active, target, config, package_digest)
}

/// Read the visible committed history; this read does not establish durability.
/// Prepared temporary files are never considered activations.
pub fn history(root: &Path) -> Result<Vec<AuthorityActivation>, AuthorityError> {
    let _root = check_root(root)?;
    Ok(read_state(root)?.activations)
}

/// Validate completely, then atomically commit the active snapshot and history
/// as one document. An exact repeat of the active package and revision is
/// refused as already active. One file lock serializes concurrent operators,
/// and every acknowledged activation is fsynced. It writes no audit record;
/// the operator command audits through
/// [`crate::bundle::Bundle::activate_target_authority`].
#[cfg(test)]
pub(crate) fn activate(
    root: &Path,
    target: &str,
    config: &EvidenceConfig,
    package_digest: &str,
    document: &AuthorityDocument,
) -> Result<AuthoritySnapshot, AuthorityError> {
    activate_with_sync(
        root,
        target,
        config,
        package_digest,
        document,
        &mut File::sync_all,
    )
}

/// Audit, validate the captured package, and commit one activation as the
/// operator command does.
///
/// The `request` entry is accepted before the authority lock is taken; a
/// refused request leaves the authority store untouched. The commit is the
/// single atomic history document, and refusals never touch it. The response
/// follows: `applied` with the activation sequence, `refused` for a validation
/// refusal, `failed` before state replacement, or `unfinished` when commit
/// durability cannot be established. A crash between commit and response
/// leaves a request without a response; inspect history before proceeding.
/// A response the destination refuses after a known durable commit is reported as
/// [`ActivationError::AppliedUnaudited`], never as a failed activation.
pub(crate) async fn activate_bundle_with_operator(
    bundle: &crate::bundle::Bundle,
    root: &Path,
    target: &str,
    document: &AuthorityDocument,
    operator_reference: Option<&str>,
    audit: &EvidenceAuditLog,
) -> Result<AuthoritySnapshot, ActivationError> {
    activate_with_operator_sync(
        root,
        target,
        &bundle.config,
        bundle.package_digest(),
        document,
        operator_reference,
        || bundle.validate_target_authority_for_activation(target, document),
        audit,
        File::sync_all,
    )
    .await
}

#[cfg(test)]
async fn activate_with_operator(
    root: &Path,
    target: &str,
    config: &EvidenceConfig,
    package_digest: &str,
    document: &AuthorityDocument,
    operator_reference: Option<&str>,
    audit: &EvidenceAuditLog,
) -> Result<AuthoritySnapshot, ActivationError> {
    activate_with_operator_sync(
        root,
        target,
        config,
        package_digest,
        document,
        operator_reference,
        || Ok(()),
        audit,
        File::sync_all,
    )
    .await
}

// Keep fault injection at the same durability boundary as the operator path.
#[allow(clippy::too_many_arguments)]
async fn activate_with_operator_sync(
    root: &Path,
    target: &str,
    config: &EvidenceConfig,
    package_digest: &str,
    document: &AuthorityDocument,
    operator_reference: Option<&str>,
    package_validation: impl FnOnce() -> Result<(), AuthorityError>,
    audit: &EvidenceAuditLog,
    mut sync: impl FnMut(&File) -> std::io::Result<()> + Send + 'static,
) -> Result<AuthoritySnapshot, ActivationError> {
    let invalid_operator_reference = operator_reference.is_some_and(|value| {
        value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
    });
    if !is_sha256_label(package_digest) {
        return Err(AuthorityError::BindingMismatch.into());
    }
    let (revision, digest) = document_identity(document)?;
    let activation_id = ulid::Ulid::generate().to_string();
    // Refuse invalid references without retaining their value or deriving a hash.
    let operator_reference_hash = operator_reference
        .filter(|_| !invalid_operator_reference)
        .map(|reference| audit.activation_operator_reference(&activation_id, reference))
        .transpose()
        .map_err(ActivationError::RequestUnaudited)?;
    audit
        .activation_request(&ActivationRequestRecord {
            activation_id: activation_id.clone(),
            package_digest: package_digest.to_owned(),
            authority_revision: revision,
            authority_digest: digest,
            operator_reference_hash,
        })
        .await
        .map_err(ActivationError::RequestUnaudited)?;
    // The authority lock is a blocking file lock; take it off the executor.
    let committed = if invalid_operator_reference {
        Err(AuthorityError::InvalidOperatorReference)
    } else if let Err(error) = package_validation() {
        Err(error)
    } else {
        let root = root.to_owned();
        let target = target.to_owned();
        let config = config.clone();
        let package_digest = package_digest.to_owned();
        let document = document.clone();
        tokio::task::spawn_blocking(move || {
            activate_with_sync(
                &root,
                &target,
                &config,
                &package_digest,
                &document,
                &mut sync,
            )
        })
        .await
        .unwrap_or(Err(AuthorityError::CommitUnfinished))
    };
    let (outcome, sequence) = match &committed {
        Ok(snapshot) => (ActivationOutcome::Applied, Some(snapshot.sequence())),
        Err(AuthorityError::CommitFailed) => (ActivationOutcome::Failed, None),
        Err(AuthorityError::CommitUnfinished) => (ActivationOutcome::Unfinished, None),
        Err(_) => (ActivationOutcome::Refused, None),
    };
    let response = audit
        .activation_response(&activation_id, outcome, sequence)
        .await;
    match (committed, response) {
        (Ok(snapshot), Ok(())) => Ok(snapshot),
        (Ok(snapshot), Err(_)) => Err(ActivationError::AppliedUnaudited {
            revision: snapshot.revision().to_owned(),
            digest: snapshot.digest().to_owned(),
            sequence: snapshot.sequence(),
        }),
        (Err(cause), Ok(())) => Err(cause.into()),
        (Err(cause), Err(_)) => Err(ActivationError::ResponseUnaudited { cause }),
    }
}

/// The committed file and every directory entry naming it must be durable
/// before acknowledgement. Repeating this barrier is necessary on retries:
/// an earlier rename can be visible even when its directory sync failed.
fn sync_committed(
    root: &Path,
    directory: &File,
    sync: &mut impl FnMut(&File) -> std::io::Result<()>,
) -> Result<(), AuthorityError> {
    let committed = crate::bundle::open_no_follow(&root.join(STATE_FILE))
        .map_err(|_| AuthorityError::CommitUnfinished)?;
    sync(&committed).map_err(|_| AuthorityError::CommitUnfinished)?;
    sync(directory).map_err(|_| AuthorityError::CommitUnfinished)?;
    // Activation may have created the store and ancestors. Syncing their
    // parent entries also covers a retry after a previous incomplete barrier.
    if let Some(parent) = root.parent() {
        for ancestor in parent.ancestors() {
            let parent = File::open(ancestor).map_err(|_| AuthorityError::CommitUnfinished)?;
            sync(&parent).map_err(|_| AuthorityError::CommitUnfinished)?;
        }
    }
    Ok(())
}

fn activate_with_sync(
    root: &Path,
    target: &str,
    config: &EvidenceConfig,
    package_digest: &str,
    document: &AuthorityDocument,
    sync: &mut impl FnMut(&File) -> std::io::Result<()>,
) -> Result<AuthoritySnapshot, AuthorityError> {
    document.validate_for(target, config)?;
    if !is_sha256_label(package_digest) {
        return Err(AuthorityError::BindingMismatch);
    }
    if !root.is_absolute() {
        return Err(AuthorityError::UnsafeStorage);
    }
    fs::create_dir_all(root).map_err(|_| AuthorityError::UnsafeStorage)?;
    let directory = check_root(root)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(root.join("authority.lock"))
        .map_err(|_| AuthorityError::UnsafeStorage)?;
    let lock_metadata = lock.metadata().map_err(|_| AuthorityError::UnsafeStorage)?;
    if !lock_metadata.is_file()
        || lock_metadata.permissions().mode() & 0o022 != 0
        || lock_metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(AuthorityError::UnsafeStorage);
    }
    fs2::FileExt::lock_exclusive(&lock).map_err(|_| AuthorityError::CommitFailed)?;
    let mut state = if root.join(STATE_FILE).exists() {
        read_state(root)?
    } else {
        AuthorityState {
            activations: Vec::new(),
        }
    };
    let (revision, digest) = document_identity(document)?;
    if let Some(active) = state.activations.last() {
        if active.document.target != target || active.document.project != document.project {
            return Err(AuthorityError::BindingMismatch);
        }
        if active.package_digest == package_digest && active.authority_revision == revision {
            // A retry after a failed durability barrier must still complete
            // it before reporting what is active.
            sync_committed(root, &directory, sync)?;
            return Err(AuthorityError::AlreadyActive {
                revision,
                sequence: active.sequence,
            });
        }
    }
    if state.activations.len() >= MAX_ACTIVATIONS {
        return Err(AuthorityError::HistoryFull);
    }
    let active = AuthorityActivation {
        sequence: state.activations.len() as u64 + 1,
        package_digest: package_digest.to_owned(),
        authority_revision: revision,
        authority_digest: digest,
        activated_at: chrono::Utc::now().to_rfc3339(),
        document: document.clone(),
    };
    state.activations.push(active.clone());
    let mut value = serde_json::to_value(&state).map_err(|_| AuthorityError::InvalidDocument)?;
    let members = value
        .as_object_mut()
        .ok_or(AuthorityError::InvalidDocument)?;
    members.insert("apiVersion".to_owned(), STATE_API_VERSION.into());
    members.insert("kind".to_owned(), "EvidenceAuthorityState".into());
    let bytes = canonicalize_json(&value).map_err(|_| AuthorityError::InvalidDocument)?;
    // The shared reader's document bound also applies on the write side, so
    // an acknowledged activation can always be captured again at startup.
    if bytes.len() > registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES {
        return Err(AuthorityError::HistoryFull);
    }
    let temporary = root.join(format!(".authority-{}.tmp", ulid::Ulid::generate()));
    let result = (|| {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| AuthorityError::CommitFailed)?;
        output
            .write_all(&bytes)
            .map_err(|_| AuthorityError::CommitFailed)?;
        sync(&output).map_err(|_| AuthorityError::CommitFailed)?;
        fs::rename(&temporary, root.join(STATE_FILE)).map_err(|_| AuthorityError::CommitFailed)?;
        sync_committed(root, &directory, sync)?;
        let captured = load(root, target, config, package_digest)
            .map_err(|_| AuthorityError::CommitUnfinished)?;
        if captured.revision() != active.authority_revision
            || captured.sequence() != active.sequence
        {
            return Err(AuthorityError::CommitUnfinished);
        }
        Ok(captured)
    })();
    if temporary.exists() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AuthorityKind, GrantCeiling, ResponseFormat, SubjectBindingMode, ValueOrigin,
    };
    use std::sync::Arc;

    fn fixture() -> (EvidenceConfig, AuthorityDocument, String) {
        let mut config = EvidenceConfig::parse_yaml(include_bytes!(
            "../../../products/evidence/fixtures/acceptance/adult-status/evidence.yaml"
        ))
        .expect("retained bounded runtime fixture");
        config.project = Some("standalone-evidence".to_owned());
        for profile in config.authority_profiles.values_mut() {
            profile.actor_kind = Some(registry_platform_oidc::ActorKind::Service);
        }
        let authority = AuthorityDocument {
            target: "local".to_owned(),
            project: "standalone-evidence".to_owned(),
            access_profiles: config.authority_profiles.clone(),
            public_check: None,
        };
        config.authority_profiles = OrderedMap::default();
        for definition in &mut config.requirements {
            definition.question = Some("Is the subject an adult?".to_owned());
            definition.grant_ceiling = Some(GrantCeiling {
                authorities: vec![AuthorityKind::Statutory],
                actor_kinds: vec![registry_platform_oidc::ActorKind::Service],
                value_origins: vec![ValueOrigin::Request],
                audiences: vec!["urn:example:audience:relying-party".to_owned()],
            });
            definition.representations = Some(vec![ResponseFormat::SignedJws]);
        }
        let package = sha256_uri(b"synthetic-package");
        (config, authority, package)
    }

    fn check_only() -> (EvidenceConfig, AuthorityDocument, String) {
        let config = crate::config::public_check_test_config();
        let document = AuthorityDocument {
            target: "local".to_owned(),
            project: "standalone-evidence".to_owned(),
            access_profiles: OrderedMap::default(),
            public_check: Some(AuthorityPublicCheck {
                requirement: config.requirements[0].id.clone(),
            }),
        };
        (config, document, sha256_uri(b"synthetic-package"))
    }

    #[test]
    fn committed_authority_state_fixture_passes_history_integrity_checks() {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.path().join(STATE_FILE))
            .unwrap()
            .write_all(include_bytes!(
                "../../../products/evidence/testdata/normalized-authority/authority-state.json"
            ))
            .unwrap();
        let entries = history(root.path()).expect("the compiled activation history is valid");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].sequence, 1);
        assert_eq!(entries[0].document.target, "local");
    }

    #[test]
    fn check_only_authority_activates_with_no_profiles_and_installs_the_activation() {
        let (config, document, package) = check_only();
        document
            .validate_for("local", &config)
            .expect("an empty profile map is a valid check-only authority");
        let root = tempfile::tempdir().unwrap();
        let snapshot = activate(root.path(), "local", &config, &package, &document).unwrap();
        assert!(snapshot.profiles().is_empty());
        let mut effective = config.clone();
        snapshot.apply_to(&mut effective);
        let activation = effective
            .public_check_activation()
            .expect("the snapshot installs the activation");
        assert_eq!(activation.requirement, config.requirements[0].id);
        assert_eq!(activation.status_output, "status");
        assert_eq!(activation.fields_output, "fields");
        assert_eq!(activation.check_code_fact, "check_code");
    }

    #[test]
    fn adding_or_removing_the_activation_changes_revision_and_grant_digest() {
        let (config, document, package) = check_only();
        let mut without = document.clone();
        without.public_check = None;
        let root = tempfile::tempdir().unwrap();
        let with = activate(root.path(), "local", &config, &package, &document).unwrap();
        let bare = activate(root.path(), "local", &config, &package, &without).unwrap();
        assert_ne!(with.revision(), bare.revision());
        assert_ne!(with.digest(), bare.digest());
        assert_ne!(
            with.effective_grant_digest(&config).unwrap(),
            bare.effective_grant_digest(&config).unwrap()
        );
    }

    #[test]
    fn a_document_without_an_activation_serializes_no_member() {
        let (_, mut document, _) = check_only();
        document.public_check = None;
        let value = serde_json::to_value(&document).unwrap();
        assert!(value.get("publicCheck").is_none());
    }

    #[test]
    fn activation_naming_an_undeclared_or_unknown_requirement_is_refused() {
        let (mut config, document, _) = check_only();
        config.requirements[0].public_check = None;
        assert!(matches!(
            document.validate_for("local", &config),
            Err(AuthorityError::PublicCheckUndeclared)
        ));

        let (config, mut unknown, _) = check_only();
        unknown.public_check = Some(AuthorityPublicCheck {
            requirement: "urn:example:fixture:requirement:missing:v1".to_owned(),
        });
        assert!(matches!(
            unknown.validate_for("local", &config),
            Err(AuthorityError::PublicCheckUndeclared)
        ));
    }

    #[test]
    fn the_activation_member_is_closed() {
        let (_, document, _) = check_only();
        let mut value = serde_json::to_value(&document).unwrap();
        value["publicCheck"]["extra"] = true.into();
        assert!(serde_json::from_value::<AuthorityDocument>(value).is_err());
    }

    #[test]
    fn omitted_profile_actor_retains_the_per_definition_actor_ceiling() {
        let (config, mut document, _) = fixture();
        for profile in document.access_profiles.values_mut() {
            profile.actor_kind = None;
        }
        document
            .validate_for("local", &config)
            .expect("an omitted profile actor leaves request-time ceiling checks intact");
        for profile in document.access_profiles.values_mut() {
            profile.actor_kind = Some(registry_platform_oidc::ActorKind::Human);
        }
        assert!(
            matches!(
                document.validate_for("local", &config),
                Err(AuthorityError::OutsideCeiling)
            ),
            "an explicit actor outside the definition ceiling is still refused"
        );
    }

    #[test]
    fn authority_activation_is_atomic_refuses_a_repeat_and_keeps_durable_history() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let first = activate(root.path(), "local", &config, &package, &document).unwrap();
        match activate(root.path(), "local", &config, &package, &document) {
            Err(AuthorityError::AlreadyActive { revision, sequence }) => {
                assert_eq!(revision, first.revision());
                assert_eq!(sequence, 1);
            }
            other => panic!("an exact repeat must be refused as already active: {other:?}"),
        }
        assert_eq!(history(root.path()).unwrap().len(), 1);
        let mut changed = document.clone();
        for profile in changed.access_profiles.values_mut() {
            profile.requester_tags =
                registry_platform_yaml::UniqueList::new(vec!["narrower-service".to_owned()])
                    .unwrap();
        }
        let next = activate(root.path(), "local", &config, &package, &changed).unwrap();
        assert_ne!(first.revision(), next.revision());
        assert_eq!(next.sequence(), 2);
        assert_eq!(
            history(root.path()).unwrap()[0].authority_revision,
            first.revision()
        );
        // A partially written candidate has no relationship to the one commit
        // point. Restart always reads the preceding complete committed state.
        fs::write(root.path().join(".authority-uncommitted.tmp"), b"truncated").unwrap();
        assert_eq!(
            load(root.path(), "local", &config, &package)
                .unwrap()
                .revision(),
            next.revision()
        );
    }

    #[test]
    fn activation_retry_requires_durable_state_and_parent_entries() {
        let (config, document, package) = fixture();
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("new-parent/new-store");
        let mut fail_directory_sync = |file: &File| {
            if file.metadata()?.is_dir() {
                Err(std::io::Error::other("injected directory sync failure"))
            } else {
                file.sync_all()
            }
        };
        assert!(matches!(
            activate_with_sync(
                &root,
                "local",
                &config,
                &package,
                &document,
                &mut fail_directory_sync
            ),
            Err(AuthorityError::CommitUnfinished)
        ));
        // The rename is visible but has not been acknowledged as durable.
        assert_eq!(history(&root).unwrap().len(), 1);
        assert!(
            matches!(
                activate_with_sync(
                    &root,
                    "local",
                    &config,
                    &package,
                    &document,
                    &mut fail_directory_sync
                ),
                Err(AuthorityError::CommitUnfinished)
            ),
            "an identical retry must not bypass the failed durability barrier"
        );
        let mut files_synced = 0;
        let mut directories_synced = 0;
        let mut sync = |file: &File| {
            if file.metadata()?.is_dir() {
                directories_synced += 1;
            } else {
                files_synced += 1;
            }
            file.sync_all()
        };
        assert!(
            matches!(
                activate_with_sync(&root, "local", &config, &package, &document, &mut sync),
                Err(AuthorityError::AlreadyActive { sequence: 1, .. })
            ),
            "the completed barrier reports the visible activation as already active"
        );
        let committed = history(&root).unwrap();
        assert_eq!(committed.len(), 1);
        assert_eq!(files_synced, 1, "retry syncs the committed state file");
        assert_eq!(
            directories_synced,
            root.ancestors().count(),
            "store and every parent entry are durable before acknowledgement"
        );
        assert_eq!(
            load(&root, "local", &config, &package).unwrap().revision(),
            committed[0].authority_revision
        );
    }

    #[test]
    fn invalid_or_out_of_ceiling_authority_never_replaces_active_snapshot() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let active = activate(root.path(), "local", &config, &package, &document).unwrap();
        let before = fs::read(root.path().join(STATE_FILE)).unwrap();
        let mut invalid = document.clone();
        for profile in invalid.access_profiles.values_mut() {
            profile.kind = AuthorityKind::Consent;
        }
        assert!(matches!(
            activate(root.path(), "local", &config, &package, &invalid),
            Err(AuthorityError::OutsideCeiling)
        ));
        assert_eq!(fs::read(root.path().join(STATE_FILE)).unwrap(), before);
        assert_eq!(
            load(root.path(), "local", &config, &package)
                .unwrap()
                .revision(),
            active.revision()
        );
        assert_eq!(history(root.path()).unwrap().len(), 1);
    }

    #[test]
    fn authority_activation_serializes_concurrent_writers() {
        let (config, document, package) = fixture();
        let root = Arc::new(tempfile::tempdir().unwrap());
        let mut threads = Vec::new();
        for index in 0..6 {
            let root = Arc::clone(&root);
            let config = config.clone();
            let package = package.clone();
            let mut document = document.clone();
            for profile in document.access_profiles.values_mut() {
                profile.requester_tags =
                    registry_platform_yaml::UniqueList::new(vec![format!("service-{index}")])
                        .unwrap();
            }
            threads.push(std::thread::spawn(move || {
                activate(root.path(), "local", &config, &package, &document)
                    .unwrap()
                    .sequence()
            }));
        }
        let mut sequences = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>();
        sequences.sort();
        assert_eq!(sequences, vec![1, 2, 3, 4, 5, 6]);
        let committed = history(root.path()).unwrap();
        assert_eq!(committed.len(), 6);
        assert_eq!(
            load(root.path(), "local", &config, &package)
                .unwrap()
                .revision(),
            committed.last().unwrap().authority_revision
        );
    }

    #[test]
    fn authority_snapshot_is_process_pinned_and_package_bound() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let first = activate(root.path(), "local", &config, &package, &document).unwrap();
        let mut changed = document.clone();
        for profile in changed.access_profiles.values_mut() {
            profile.requester_tags =
                registry_platform_yaml::UniqueList::new(vec!["next-process".to_owned()]).unwrap();
        }
        let next = activate(root.path(), "local", &config, &package, &changed).unwrap();
        assert_ne!(first.revision(), next.revision());
        assert_eq!(first.profiles(), &document.access_profiles);
        assert!(matches!(
            load(root.path(), "local", &config, &sha256_uri(b"other-package")),
            Err(AuthorityError::BindingMismatch)
        ));
        assert!(matches!(
            load(root.path(), "other-target", &config, &package),
            Err(AuthorityError::BindingMismatch)
        ));
    }

    #[test]
    fn bind_activation_matches_load_without_re_reading_storage() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let expected = activate(root.path(), "local", &config, &package, &document).unwrap();
        let entries = history(root.path()).unwrap();
        let active = entries.last().cloned().expect("one committed activation");

        let bound = bind_activation(active.clone(), "local", &config, &package).unwrap();
        assert_eq!(bound.revision(), expected.revision());
        assert_eq!(bound.digest(), expected.digest());
        assert_eq!(bound.sequence(), expected.sequence());

        assert!(matches!(
            bind_activation(
                active.clone(),
                "local",
                &config,
                &sha256_uri(b"other-package")
            ),
            Err(AuthorityError::BindingMismatch)
        ));
        assert!(matches!(
            bind_activation(active.clone(), "other-target", &config, &package),
            Err(AuthorityError::BindingMismatch)
        ));

        let mut widened = active;
        for profile in widened.document.access_profiles.values_mut() {
            profile.grants[0].purpose = "another-purpose".to_owned();
        }
        assert!(matches!(
            bind_activation(widened, "local", &config, &package),
            Err(AuthorityError::OutsideCeiling)
        ));
    }

    #[test]
    fn target_grants_cannot_widen_any_definition_ceiling() {
        let (config, document, _) = fixture();
        let mutate = |change: fn(&mut AuthorityProfile)| {
            let mut candidate = document.clone();
            for profile in candidate.access_profiles.values_mut() {
                change(profile);
            }
            assert!(candidate.validate_for("local", &config).is_err());
        };
        mutate(|profile| profile.kind = AuthorityKind::Organizational);
        mutate(|profile| profile.actor_kind = Some(registry_platform_oidc::ActorKind::Agent));
        mutate(|profile| profile.actor_kind = Some(registry_platform_oidc::ActorKind::Human));
        mutate(|profile| profile.grants[0].purpose = "another-purpose".to_owned());
        mutate(|profile| profile.grants[0].response_formats = vec![ResponseFormat::UnsignedJson]);
        mutate(|profile| {
            profile.grants[0].subject_binding_modes = vec![SubjectBindingMode::HolderBound]
        });
        mutate(|profile| profile.grants[0].subjects[0].role = "another-role".to_owned());
        mutate(|profile| {
            profile.grants[0].subjects[0].selector_profile = "another-selector".to_owned()
        });
        mutate(|profile| {
            profile.grants[0].subjects[0].value_origin = ValueOrigin::AuthenticatedContext
        });
        mutate(|profile| profile.grants[0].subjects.clear());
        mutate(|profile| profile.grants[0].requirement = "adult-status".to_owned());
    }

    #[test]
    fn authority_storage_rejects_symlinks_and_unsafe_permissions() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        activate(root.path(), "local", &config, &package, &document).unwrap();
        fs::set_permissions(
            root.path().join(STATE_FILE),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert!(matches!(
            load(root.path(), "local", &config, &package),
            Err(AuthorityError::UnsafeStorage)
        ));
        fs::set_permissions(
            root.path().join(STATE_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let alias_root = root.path().join("alias");
        std::os::unix::fs::symlink(root.path(), &alias_root).unwrap();
        assert!(matches!(
            load(&alias_root, "local", &config, &package),
            Err(AuthorityError::UnsafeStorage)
        ));
    }

    #[test]
    fn authority_reader_rejects_old_envelopes_and_duplicate_members() {
        let old = b"apiVersion: id.registrystack.org/formats/evidence/access-policy/v1alpha1\nkind: EvidenceAccessPolicy\n";
        assert!(AuthorityDocument::parse("authority.yaml", old).is_err());
        let duplicate = format!("apiVersion: {AUTHORITY_API_VERSION}\nkind: {AUTHORITY_KIND}\ntarget: local\ntarget: other\nproject: standalone-evidence\naccessProfiles: {{}}\n");
        assert!(AuthorityDocument::parse("authority.yaml", duplicate.as_bytes()).is_err());
    }

    /// An audit sink that keeps every accepted line and refuses every line
    /// after the first `accepted` ones.
    #[derive(Clone)]
    struct RecordingSink {
        lines: Arc<std::sync::Mutex<Vec<u8>>>,
        written: Arc<std::sync::Mutex<usize>>,
        accepted: usize,
    }

    impl Write for RecordingSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut written = self.written.lock().unwrap();
            if *written >= self.accepted {
                return Err(std::io::Error::other("audit sink refusal canary"));
            }
            *written += bytes.iter().filter(|byte| **byte == b'\n').count();
            self.lines.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl RecordingSink {
        fn accepting(accepted: usize) -> (Self, EvidenceAuditLog) {
            let sink = Self {
                lines: Arc::default(),
                written: Arc::default(),
                accepted,
            };
            let log = EvidenceAuditLog::with_writer(
                registry_platform_audit::AuditWriter::from_line_sink(
                    Box::new(sink.clone()),
                    registry_platform_config::Posture::Production,
                ),
                b"activation-audit-key-canary-32-bytes".to_vec(),
                1,
            )
            .unwrap();
            (sink, log)
        }

        fn entries(&self) -> Vec<serde_json::Value> {
            String::from_utf8(self.lines.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    fn narrowed(document: &AuthorityDocument, tag: &str) -> AuthorityDocument {
        let mut changed = document.clone();
        for profile in changed.access_profiles.values_mut() {
            profile.requester_tags =
                registry_platform_yaml::UniqueList::new(vec![tag.to_owned()]).unwrap();
        }
        changed
    }

    #[tokio::test]
    async fn audited_post_rename_sync_failure_is_unfinished() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let (sink, audit) = RecordingSink::accepting(usize::MAX);
        let result = activate_with_operator_sync(
            root.path(),
            "local",
            &config,
            &package,
            &document,
            None,
            || Ok(()),
            &audit,
            |file| {
                if file.metadata()?.is_dir() {
                    Err(std::io::Error::other("injected directory sync failure"))
                } else {
                    file.sync_all()
                }
            },
        )
        .await;
        assert!(
            matches!(
                result,
                Err(ActivationError::Authority(AuthorityError::CommitUnfinished))
            ),
            "uncertain durability cannot acknowledge success"
        );
        let visible = load(root.path(), "local", &config, &package).unwrap();
        assert_eq!(visible.sequence(), 1);
        assert_eq!(history(root.path()).unwrap().len(), 1);
        let entries = sink.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        assert_eq!(entries[1]["record"]["outcome"], "unfinished");
        assert!(entries[1]["record"]["activationSequence"].is_null());
    }

    #[tokio::test]
    async fn audited_pre_rename_sync_failure_leaves_authority_unchanged() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        activate(root.path(), "local", &config, &package, &document).unwrap();
        let before = fs::read(root.path().join(STATE_FILE)).unwrap();
        let (sink, audit) = RecordingSink::accepting(usize::MAX);
        let result = activate_with_operator_sync(
            root.path(),
            "local",
            &config,
            &package,
            &narrowed(&document, "next-service"),
            None,
            || Ok(()),
            &audit,
            |_| {
                Err(std::io::Error::other(
                    "injected temporary file sync failure",
                ))
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(ActivationError::Authority(AuthorityError::CommitFailed))
        ));
        assert_eq!(fs::read(root.path().join(STATE_FILE)).unwrap(), before);
        let entries = sink.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        assert_eq!(entries[1]["record"]["outcome"], "failed");
        assert!(entries[1]["record"]["activationSequence"].is_null());
    }

    #[tokio::test]
    async fn invalid_operator_references_are_audited_without_values_or_mutation() {
        let (config, document, package) = fixture();
        for existing in [false, true] {
            for reference in [
                String::new(),
                "x".repeat(257),
                "é".repeat(129),
                "operator-reference-canary\n".to_owned(),
                "operator-reference-canary\0".to_owned(),
                "operator-reference-canary\u{85}".to_owned(),
            ] {
                let temporary = tempfile::tempdir().unwrap();
                let root = temporary.path().join("authority");
                if existing {
                    activate(&root, "local", &config, &package, &document).unwrap();
                }
                let before = fs::read(root.join(STATE_FILE)).ok();
                let (sink, audit) = RecordingSink::accepting(usize::MAX);
                let result = activate_with_operator(
                    &root,
                    "local",
                    &config,
                    &package,
                    &document,
                    Some(&reference),
                    &audit,
                )
                .await;
                assert!(matches!(
                    result,
                    Err(ActivationError::Authority(
                        AuthorityError::InvalidOperatorReference
                    ))
                ));
                assert_eq!(fs::read(root.join(STATE_FILE)).ok(), before);
                assert_eq!(root.exists(), existing);
                let entries = sink.entries();
                assert_eq!(entries.len(), 2);
                assert_eq!(entries[0]["phase"], "request");
                assert_eq!(entries[1]["phase"], "response");
                assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
                assert!(entries[0]["record"]["operatorReferenceHash"].is_null());
                assert_eq!(entries[1]["record"]["outcome"], "refused");
                assert!(entries[1]["record"]["activationSequence"].is_null());
                let text = serde_json::to_string(&entries).unwrap();
                assert!(!text.contains("operator-reference-canary"));
                if !reference.is_empty() {
                    assert!(!text.contains(&reference));
                }
            }
        }
    }

    #[tokio::test]
    async fn invalid_operator_reference_preserves_audit_failure_semantics() {
        let (config, document, package) = fixture();
        for accepted in [0, 1] {
            let temporary = tempfile::tempdir().unwrap();
            let root = temporary.path().join("authority");
            let (sink, audit) = RecordingSink::accepting(accepted);
            let error = activate_with_operator(
                &root,
                "local",
                &config,
                &package,
                &document,
                Some("operator-reference-canary\n"),
                &audit,
            )
            .await
            .unwrap_err();
            match accepted {
                0 => assert!(matches!(error, ActivationError::RequestUnaudited(_))),
                1 => assert!(matches!(
                    error,
                    ActivationError::ResponseUnaudited {
                        cause: AuthorityError::InvalidOperatorReference
                    }
                )),
                _ => unreachable!(),
            }
            assert!(!root.exists());
            let entries = sink.entries();
            assert_eq!(entries.len(), accepted);
            if let Some(request) = entries.first() {
                assert!(request["record"]["operatorReferenceHash"].is_null());
            }
        }
    }

    #[tokio::test]
    async fn boundary_length_operator_references_remain_keyed_and_scoped() {
        let (config, document, package) = fixture();
        for reference in ["x".to_owned(), "x".repeat(256), "é".repeat(128)] {
            let root = tempfile::tempdir().unwrap();
            let (sink, audit) = RecordingSink::accepting(usize::MAX);
            activate_with_operator(
                root.path(),
                "local",
                &config,
                &package,
                &document,
                Some(&reference),
                &audit,
            )
            .await
            .unwrap();
            let entries = sink.entries();
            assert_eq!(
                entries[0]["record"]["operatorReferenceHash"],
                audit
                    .activation_operator_reference(
                        entries[0]["correlation"].as_str().unwrap(),
                        &reference,
                    )
                    .unwrap()
            );
            assert_eq!(entries[1]["record"]["outcome"], "applied");
            assert_eq!(entries[1]["record"]["activationSequence"], 1);
        }
    }

    #[tokio::test]
    async fn applied_activation_writes_a_correlated_request_and_response() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let (sink, audit) = RecordingSink::accepting(usize::MAX);
        let active = activate_with_operator(
            root.path(),
            "local",
            &config,
            &package,
            &document,
            Some("operator-reference-canary"),
            &audit,
        )
        .await
        .unwrap();
        let entries = sink.entries();
        assert_eq!(entries.len(), 2);
        let (request, response) = (&entries[0], &entries[1]);
        assert_eq!(request["schema"], "evidence-activation-audit/v1");
        assert_eq!(request["phase"], "request");
        assert_eq!(response["phase"], "response");
        assert_eq!(request["correlation"], response["correlation"]);
        assert_eq!(request["record"]["activationId"], request["correlation"]);
        assert_eq!(request["record"]["packageDigest"], package);
        assert_eq!(request["record"]["authorityRevision"], active.revision());
        assert_eq!(request["record"]["authorityDigest"], active.digest());
        assert_eq!(
            request["record"]["operatorReferenceHash"],
            audit
                .activation_operator_reference(
                    request["correlation"].as_str().unwrap(),
                    "operator-reference-canary"
                )
                .unwrap()
        );
        assert_eq!(response["record"]["outcome"], "applied");
        assert_eq!(response["record"]["activationSequence"], 1);
        let text = String::from_utf8(sink.lines.lock().unwrap().clone()).unwrap();
        assert!(!text.contains("operator-reference-canary"));
        assert!(!text.contains("requesterTags"));
        assert!(!text.contains("grants"));
        let state = fs::read_to_string(root.path().join(STATE_FILE)).unwrap();
        assert!(!state.contains("operator-reference-canary"));
        assert!(!state.contains("activationId"));
    }

    #[tokio::test]
    async fn refused_request_entry_leaves_authority_state_untouched() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join("store");
        let (_, refusing) = RecordingSink::accepting(0);
        assert!(matches!(
            activate_with_operator(&store, "local", &config, &package, &document, None, &refusing)
                .await,
            Err(ActivationError::RequestUnaudited(_))
        ));
        assert!(
            !store.exists(),
            "a refused request creates no authority store"
        );
        let active = activate(&store, "local", &config, &package, &document).unwrap();
        let before = fs::read(store.join(STATE_FILE)).unwrap();
        assert!(matches!(
            activate_with_operator(
                &store,
                "local",
                &config,
                &package,
                &narrowed(&document, "next-service"),
                None,
                &refusing
            )
            .await,
            Err(ActivationError::RequestUnaudited(_))
        ));
        assert_eq!(fs::read(store.join(STATE_FILE)).unwrap(), before);
        assert_eq!(
            load(&store, "local", &config, &package).unwrap().revision(),
            active.revision()
        );
    }

    #[tokio::test]
    async fn validation_refusals_are_audited_and_never_fill_history() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let (sink, audit) = RecordingSink::accepting(usize::MAX);
        let mut other_project = document.clone();
        other_project.project = "other-project".to_owned();
        assert!(matches!(
            activate_with_operator(
                root.path(),
                "local",
                &config,
                &package,
                &other_project,
                None,
                &audit
            )
            .await,
            Err(ActivationError::Authority(AuthorityError::BindingMismatch))
        ));
        let entries = sink.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        assert_eq!(entries[1]["record"]["outcome"], "refused");
        assert!(entries[1]["record"]["activationSequence"].is_null());
        assert!(
            !root.path().join(STATE_FILE).exists(),
            "a refusal never writes authority state"
        );

        activate_with_operator(
            root.path(),
            "local",
            &config,
            &package,
            &document,
            None,
            &audit,
        )
        .await
        .unwrap();
        let before = fs::read(root.path().join(STATE_FILE)).unwrap();
        // More refusals than the history bound holds leave history alone.
        for _ in 0..=MAX_ACTIVATIONS {
            assert!(activate_with_operator(
                root.path(),
                "local",
                &config,
                &package,
                &other_project,
                None,
                &audit
            )
            .await
            .is_err());
        }
        assert!(matches!(
            activate_with_operator(
                root.path(),
                "local",
                &config,
                &package,
                &document,
                None,
                &audit
            )
            .await,
            Err(ActivationError::Authority(AuthorityError::AlreadyActive {
                sequence: 1,
                ..
            }))
        ));
        assert_eq!(fs::read(root.path().join(STATE_FILE)).unwrap(), before);
        let next = activate_with_operator(
            root.path(),
            "local",
            &config,
            &package,
            &narrowed(&document, "next-service"),
            None,
            &audit,
        )
        .await
        .expect("refusals never consume the activation history bound");
        assert_eq!(next.sequence(), 2);
        let entries = sink.entries();
        let outcomes = entries
            .iter()
            .filter(|entry| entry["phase"] == "response")
            .map(|entry| entry["record"]["outcome"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(outcomes.len(), MAX_ACTIVATIONS + 5);
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| *outcome == "applied")
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn response_refused_after_commit_reports_applied_unaudited() {
        let (config, document, package) = fixture();
        let root = tempfile::tempdir().unwrap();
        let (sink, audit) = RecordingSink::accepting(1);
        let error = activate_with_operator(
            root.path(),
            "local",
            &config,
            &package,
            &document,
            None,
            &audit,
        )
        .await
        .unwrap_err();
        let committed = history(root.path()).unwrap();
        assert_eq!(committed.len(), 1);
        match &error {
            ActivationError::AppliedUnaudited {
                revision,
                digest,
                sequence,
            } => {
                assert_eq!(revision, &committed[0].authority_revision);
                assert_eq!(digest, &committed[0].authority_digest);
                assert_eq!(*sequence, 1);
            }
            other => panic!("a committed activation is never reported as failed: {other:?}"),
        }
        assert!(error
            .to_string()
            .contains("evidence authority history --runtime-config"));
        let entries = sink.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["phase"], "request");
    }

    #[tokio::test]
    async fn audited_activations_stay_serialized_by_the_authority_lock() {
        let (config, document, package) = fixture();
        let root = Arc::new(tempfile::tempdir().unwrap());
        let (sink, audit) = RecordingSink::accepting(usize::MAX);
        let audit = Arc::new(audit);
        let mut tasks = Vec::new();
        for index in 0..6 {
            let root = Arc::clone(&root);
            let audit = Arc::clone(&audit);
            let config = config.clone();
            let package = package.clone();
            let document = narrowed(&document, &format!("service-{index}"));
            tasks.push(tokio::spawn(async move {
                activate_with_operator(
                    root.path(),
                    "local",
                    &config,
                    &package,
                    &document,
                    None,
                    &audit,
                )
                .await
                .unwrap()
                .sequence()
            }));
        }
        let mut sequences = Vec::new();
        for task in tasks {
            sequences.push(task.await.unwrap());
        }
        sequences.sort();
        assert_eq!(sequences, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(history(root.path()).unwrap().len(), 6);
        let mut applied = sink
            .entries()
            .iter()
            .filter(|entry| entry["phase"] == "response")
            .map(|entry| entry["record"]["activationSequence"].as_u64().unwrap())
            .collect::<Vec<_>>();
        applied.sort();
        assert_eq!(applied, vec![1, 2, 3, 4, 5, 6]);
    }
}
