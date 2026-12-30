// SPDX-License-Identifier: Apache-2.0
//! The connection to the document store that keeps the files of review
//! results. Casework reserves, reads and removes documents under its own
//! service account, as their custodian; no caller credential is ever sent.

use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use registry_casework_core::{
    ContentDigest, ReviewResultFile, ReviewTaskFileStatus, MAXIMUM_RESULT_FILE_BYTES,
};
use registry_documents_client::{
    BearerToken, CustodianRef, Digest, DocumentAction, DocumentStatus, DocumentVersionView,
    DocumentsClient, DocumentsClientConfig, DocumentsClientError, DocumentsProtocolFailure,
    ExternalId, ProblemCode, ReservationView, ReserveDocumentRequest, UploadBody,
};
use registry_platform_config::{Posture, SecretResolver};
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::client::{ServiceBaseUrl, TokenError, TokenProvider};
use registry_platform_httputil::{
    valid_resource_uri, validate_requested_scopes, PeerPolicy, PrivateKeyJwt, PrivateKeyJwtConfig,
};
use reqwest::Url;
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

const TOKEN_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an opening waits for memory, or an upload for its turn to reserve,
/// before it answers "try again".
const TURN_WAIT: Duration = Duration::from_secs(10);
/// How many reservations run at once. One goes on when its sender leaves, so
/// the number of open requests does not bound them.
const RESERVATIONS_AT_ONCE: u32 = 16;
/// The file bytes all openings together hold in memory. A file is held whole
/// so that nothing is sent before its digest is checked.
const DOWNLOAD_MEMORY_MEBIBYTES: u32 = 128;
const MEBIBYTE: u64 = 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
/// How long one file may take to arrive from the document store, and again to
/// leave to its reader: a floor, plus an allowance for every mebibyte. These
/// are the document store's own defaults.
const TRANSFER_FLOOR: Duration = Duration::from_secs(60);
const TRANSFER_PER_MEBIBYTE: Duration = Duration::from_secs(8);

/// The Document Store that keeps the files review results name.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DocumentStoreConfig {
    /// The Document Store's base URL.
    #[serde(deserialize_with = "registry_casework_core::typed::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: String,
    /// The Document Store policy the files are held under.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub policy_id: registry_platform_yaml::LocalId,
    /// The subject the Document Store knows this Casework service by. Casework
    /// sends no file unless the Document Store names this service as the
    /// custodian.
    pub custodian_subject: ExternalId,
    /// The token endpoint that issues Casework's Document Store token.
    #[serde(deserialize_with = "registry_casework_core::typed::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub token_endpoint: String,
    /// The OAuth client identifier of this Casework service.
    #[serde(deserialize_with = "crate::config::secret_reference")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_config::SecretReference")
    )]
    pub client_id_ref: String,
    /// The private JWK that signs the client assertion.
    #[serde(deserialize_with = "crate::config::secret_reference")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_config::SecretReference")
    )]
    pub client_assertion_key_ref: String,
    /// The audience of the client assertion.
    pub client_assertion_audience: String,
    /// The resource indicator to request, when the issuer needs one.
    #[serde(default)]
    pub resource: Option<String>,
    /// The scopes to request, when the issuer needs them named.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

impl DocumentStoreConfig {
    /// Refuse what building the connection would refuse, at the member that
    /// breaks the rule and without resolving a secret.
    pub(crate) fn check_offline(&self) -> Result<(), (&'static str, String)> {
        let base_url = Url::parse(&self.base_url)
            .map_err(|_| ("baseUrl", "the service base URL must be a URL".to_owned()))?;
        ServiceBaseUrl::new(base_url).map_err(|error| ("baseUrl", error.to_string()))?;
        let endpoint = Url::parse(&self.token_endpoint).map_err(|_| {
            (
                "tokenEndpoint",
                "the token endpoint must be a URL".to_owned(),
            )
        })?;
        PrivateKeyJwtConfig::check_identity(&endpoint, "offline-check", "offline-check")
            .map_err(|error| ("tokenEndpoint", token_rule(error)))?;
        PrivateKeyJwtConfig::check_identity(
            &endpoint,
            "offline-check",
            &self.client_assertion_audience,
        )
        .map_err(|error| ("clientAssertionAudience", token_rule(error)))?;
        if self
            .resource
            .as_deref()
            .is_some_and(|resource| !valid_resource_uri(resource))
        {
            return Err((
                "resource",
                "the resource must be one absolute URI without a fragment or userinfo".to_owned(),
            ));
        }
        if let Some(scopes) = &self.scopes {
            validate_requested_scopes(scopes).map_err(|error| ("scopes", token_rule(error)))?;
        }
        Ok(())
    }
}

fn token_rule(error: TokenError) -> String {
    match error {
        TokenError::Configuration { reason } => reason.to_owned(),
        other => other.to_string(),
    }
}

/// Why the document store did not do what Casework asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DocumentStoreError {
    /// No usable answer. Nothing is known to have changed, so the same call
    /// may be repeated.
    #[error("the document store is unavailable")]
    Unavailable,
    /// The document policy or the content check on arrival refuses the file.
    #[error("the document store does not accept the file")]
    NotAccepted,
    /// The reservation lapsed or the document is not known.
    #[error("the document store no longer holds the document")]
    Gone,
    /// The version exists but is not released now.
    #[error("the document store does not release the file")]
    NotReleased,
}

/// A reservation the document store holds for one file.
#[derive(Debug)]
pub(crate) struct Reservation {
    pub(crate) file: ReviewResultFile,
    pub(crate) status: ReviewTaskFileStatus,
    view: ReservationView,
}

impl Reservation {
    /// Whether the reserved version is ready, or can still get there by
    /// sending its content or waiting for its check.
    pub(crate) fn can_become_ready(&self) -> bool {
        match self.status {
            ReviewTaskFileStatus::AwaitingContent => upload_is_open(&self.view),
            ReviewTaskFileStatus::Pending | ReviewTaskFileStatus::Ready => true,
            ReviewTaskFileStatus::Rejected | ReviewTaskFileStatus::Unavailable => false,
        }
    }
}

/// Whether the time to upload to a reservation has not passed yet.
fn upload_is_open(view: &ReservationView) -> bool {
    chrono::DateTime::parse_from_rfc3339(&view.upload_expires_at)
        .is_ok_and(|expires_at| expires_at > chrono::Utc::now())
}

/// The document store, reached under Casework's own service account.
pub struct DocumentStore {
    client: DocumentsClient,
    tokens: Arc<dyn TokenProvider>,
    policy_id: String,
    custodian: ExternalId,
    downloads: Arc<Semaphore>,
    reservations: Arc<Semaphore>,
}

impl std::fmt::Debug for DocumentStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DocumentStore")
            .field("policy_id", &self.policy_id)
            .finish_non_exhaustive()
    }
}

impl DocumentStore {
    /// A connection over an already built client and token source.
    pub fn new(
        base_url: Url,
        peer_policy: PeerPolicy,
        tokens: Arc<dyn TokenProvider>,
        policy_id: impl Into<String>,
        custodian: ExternalId,
    ) -> Result<Self, DocumentStoreError> {
        let client = DocumentsClient::new(
            DocumentsClientConfig::new(base_url, peer_policy)
                .with_connect_timeout(CONNECT_TIMEOUT)
                .with_maximum_download_bytes(MAXIMUM_RESULT_FILE_BYTES),
        )
        .map_err(|_| DocumentStoreError::Unavailable)?;
        Ok(Self {
            client,
            tokens,
            policy_id: policy_id.into(),
            custodian,
            downloads: Arc::new(Semaphore::new(DOWNLOAD_MEMORY_MEBIBYTES as usize)),
            reservations: Arc::new(Semaphore::new(RESERVATIONS_AT_ONCE as usize)),
        })
    }

    /// Build the configured connection without contacting the service. The
    /// error names the member to correct and never a value.
    pub(crate) fn from_config(
        config: &DocumentStoreConfig,
        secrets: &SecretResolver,
        posture: Posture,
    ) -> Result<Self, &'static str> {
        config.check_offline().map_err(|(member, _)| member)?;
        let client_id = secrets
            .resolve(&config.client_id_ref)
            .map_err(|_| "clientIdRef")?;
        let client_id = std::str::from_utf8(client_id.expose_secret())
            .ok()
            .filter(|value| (1..=512).contains(&value.len()))
            .ok_or("clientIdRef")?;
        let key = secrets
            .resolve(&config.client_assertion_key_ref)
            .map_err(|_| "clientAssertionKeyRef")?;
        let key = std::str::from_utf8(key.expose_secret())
            .ok()
            .and_then(|key| PrivateJwk::parse(key).ok())
            .ok_or("clientAssertionKeyRef")?;
        let endpoint = Url::parse(&config.token_endpoint).map_err(|_| "tokenEndpoint")?;
        let mut token = PrivateKeyJwtConfig::new(endpoint, client_id, key)
            .with_attempt_timeout(TOKEN_ATTEMPT_TIMEOUT)
            .with_connect_timeout(CONNECT_TIMEOUT)
            .with_audience(&config.client_assertion_audience);
        if let Some(resource) = &config.resource {
            token = token.with_resource(resource);
        }
        if let Some(scopes) = &config.scopes {
            token = token.with_scopes(scopes.clone());
        }
        let tokens = PrivateKeyJwt::new(token).map_err(|_| "tokenEndpoint")?;
        Self::new(
            Url::parse(&config.base_url).map_err(|_| "baseUrl")?,
            PeerPolicy::from_posture(posture),
            Arc::new(tokens),
            config.policy_id.as_str(),
            config.custodian_subject.clone(),
        )
        .map_err(|_| "baseUrl")
    }

    /// Callers ask the token endpoint one after another, so the limit covers
    /// the wait for the others as well.
    async fn token(&self) -> Result<BearerToken, DocumentStoreError> {
        tokio::time::timeout(TOKEN_ATTEMPT_TIMEOUT, self.tokens.bearer_token())
            .await
            .map_err(|_| {
                tracing::warn!("Casework did not obtain its document store token in time");
                DocumentStoreError::Unavailable
            })?
            .map_err(|error| {
                tracing::warn!(
                    kind = error.kind(),
                    "Casework could not obtain its document store token"
                );
                DocumentStoreError::Unavailable
            })
    }

    /// The client of one call, carrying the request's trace when there is one.
    fn client(&self) -> DocumentsClient {
        let trace = crate::http::REQUEST_TRACE.try_with(Clone::clone).ok();
        self.client.with_trace_context(trace.as_ref())
    }

    /// The turn of one reservation, held until the case took it or gave it up.
    pub(crate) async fn reservation_turn(
        &self,
    ) -> Result<OwnedSemaphorePermit, DocumentStoreError> {
        tokio::time::timeout(TURN_WAIT, Arc::clone(&self.reservations).acquire_owned())
            .await
            .map_err(|_| {
                tracing::warn!(
                    "too many files are being reserved at once; the caller may try again"
                );
                DocumentStoreError::Unavailable
            })?
            .map_err(|_| DocumentStoreError::Unavailable)
    }

    /// Wait until every reservation under way has ended.
    pub(crate) async fn reservations_ended(&self) {
        // The semaphore is never closed, so this only waits.
        let _ = self.reservations.acquire_many(RESERVATIONS_AT_ONCE).await;
    }

    /// Reserve a place for one file, or find the reservation `file_id`
    /// already made. No byte is sent unless the answer lets Casework remove
    /// the document: only the custodian can, so a wrong custodian is refused
    /// here instead of giving the file to someone else. A lapsed reservation
    /// takes no byte, so it is left to the caller, who makes another one.
    pub(crate) async fn reserve(
        &self,
        file_id: Uuid,
        media_type: &str,
        length: u64,
        digest: &ContentDigest,
    ) -> Result<Reservation, DocumentStoreError> {
        let request = ReserveDocumentRequest {
            policy_id: self.policy_id.clone(),
            custodian: Some(CustodianRef {
                sign_in_issuer: None,
                subject: self.custodian.clone(),
            }),
            expected_digest: stored_digest(digest)?,
            length,
            media_type: media_type.to_owned(),
            issuing_institution: None,
            label: None,
            party: None,
        };
        let view = self
            .client()
            .reserve_document(&self.token().await?, &file_id.to_string(), &request)
            .await
            .map_err(|error| refused("reserve", &error))?
            .value;
        let status = task_file_status(view.document.version.status);
        let removable = view
            .document
            .actions
            .contains(&DocumentAction::RequestErasure);
        if !removable && status == ReviewTaskFileStatus::AwaitingContent && upload_is_open(&view) {
            tracing::error!(
                "the document store does not name Casework as the custodian; no file was sent. \
                 Set documentStore.custodianSubject to the subject of Casework's own service \
                 account. If you corrected the document policy instead, this file is accepted \
                 once its earlier reservation lapses"
            );
            return Err(DocumentStoreError::Unavailable);
        }
        let file = ReviewResultFile {
            document_id: identifier(&view.document.id)?,
            version_id: identifier(&view.document.version.id)?,
            digest: digest.clone(),
            media_type: media_type.to_owned(),
            byte_size: length,
        };
        if !names_version(&view.document.version, &file) {
            tracing::error!("the document store reserved another file than the one asked for");
            return Err(DocumentStoreError::Unavailable);
        }
        Ok(Reservation { file, status, view })
    }

    /// Stream the reserved content. The document store checks its length and
    /// digest and keeps nothing that differs.
    pub(crate) async fn send(
        &self,
        reservation: &Reservation,
        content: Body,
    ) -> Result<ReviewTaskFileStatus, DocumentStoreError> {
        let view = self
            .client()
            .upload_content(
                &self.token().await?,
                &reservation.view,
                UploadBody::wrap(RelayedBody(Mutex::new(content))),
            )
            .await
            .map_err(|error| refused("upload", &error))?
            .value;
        Ok(task_file_status(view.version.status))
    }

    /// Where the exact version `file` names stands now. A document the store
    /// does not know, or one that holds another version, is unavailable.
    pub(crate) async fn status(
        &self,
        file: &ReviewResultFile,
    ) -> Result<ReviewTaskFileStatus, DocumentStoreError> {
        let view = match self
            .client()
            .document(&self.token().await?, &file.document_id.to_string())
            .await
            .map_err(|error| refused("read", &error))
        {
            Ok(view) => view.value,
            Err(DocumentStoreError::Gone) => return Ok(ReviewTaskFileStatus::Unavailable),
            Err(error) => return Err(error),
        };
        if !names_version(&view.version, file) {
            tracing::error!("the document store holds another version than the one Casework named");
            return Ok(ReviewTaskFileStatus::Unavailable);
        }
        Ok(task_file_status(view.version.status))
    }

    /// The whole file, after its length and digest are checked. Nothing is
    /// returned when either differs.
    pub(crate) async fn open(
        &self,
        file: &ReviewResultFile,
    ) -> Result<OpenedFile, DocumentStoreError> {
        let mebibytes = u32::try_from(file.byte_size.div_ceil(MEBIBYTE))
            .unwrap_or(DOWNLOAD_MEMORY_MEBIBYTES)
            .clamp(1, DOWNLOAD_MEMORY_MEBIBYTES);
        let memory = tokio::time::timeout(
            TURN_WAIT,
            Arc::clone(&self.downloads).acquire_many_owned(mebibytes),
        )
        .await
        .map_err(|_| {
            tracing::warn!("too many files are being opened at once; the caller may try again");
            DocumentStoreError::Unavailable
        })?
        .map_err(|_| DocumentStoreError::Unavailable)?;
        let deadline = transfer_deadline(file.byte_size);
        let expected = stored_digest(&file.digest)?;
        let content = tokio::time::timeout(deadline, async {
            self.client()
                .download_content(
                    &self.token().await?,
                    &file.document_id.to_string(),
                    &file.version_id.to_string(),
                    &expected,
                )
                .await
                .map_err(|error| refused("open", &error))
        })
        .await
        .map_err(|_| {
            tracing::warn!("a file did not arrive from the document store in time");
            DocumentStoreError::Unavailable
        })??
        .value;
        if content.bytes.len() as u64 != file.byte_size {
            tracing::error!("the document store returned a file of another length");
            return Err(DocumentStoreError::Unavailable);
        }
        Ok(OpenedFile {
            media_type: file.media_type.clone(),
            bytes: content.bytes,
            memory,
            deadline,
        })
    }

    /// Ask for a document's removal. Asking twice is one removal. The store
    /// keeps the record of a removed document, so one it does not know is not
    /// a removed one: Casework may be calling it under another account.
    pub(crate) async fn erase(&self, document_id: Uuid) -> Result<(), DocumentStoreError> {
        self.client()
            .request_erasure(&self.token().await?, &document_id.to_string())
            .await
            .map_err(|error| refused("remove", &error))?;
        Ok(())
    }
}

/// A checked file on its way to one reader. Its share of the memory limit is
/// returned when the last byte is handed over or the deadline of its length
/// passes, whichever is first.
#[derive(Debug)]
pub struct OpenedFile {
    pub media_type: String,
    bytes: Vec<u8>,
    memory: OwnedSemaphorePermit,
    deadline: Duration,
}

impl OpenedFile {
    #[must_use]
    pub fn length(&self) -> usize {
        self.bytes.len()
    }

    /// Must be called within a Tokio runtime: the deadline runs as its own
    /// task, so it passes even while the reader takes nothing.
    pub fn into_body(self) -> Body {
        let state = Arc::new(Mutex::new(Release::Sending {
            bytes: self.bytes,
            sent: 0,
            _memory: self.memory,
        }));
        let expiring = Arc::clone(&state);
        let timer = tokio::spawn(async move {
            tokio::time::sleep(self.deadline).await;
            let mut release = expiring.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(*release, Release::Sending { .. }) {
                tracing::warn!("a reader did not take a file in time; the answer was cut off");
                *release = Release::Expired;
            }
        });
        Body::from_stream(ReleaseBody { state, timer })
    }
}

enum Release {
    Sending {
        bytes: Vec<u8>,
        sent: usize,
        _memory: OwnedSemaphorePermit,
    },
    Expired,
    Done,
}

/// The bytes of one opened file, handed out in copied chunks so that a chunk
/// the connection still holds never keeps the whole file in memory. After the
/// deadline it ends with an error, so the answer is cut off and never looks
/// complete.
struct ReleaseBody {
    state: Arc<Mutex<Release>>,
    timer: tokio::task::JoinHandle<()>,
}

impl Drop for ReleaseBody {
    fn drop(&mut self) {
        self.timer.abort();
    }
}

impl futures::Stream for ReleaseBody {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut release = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Poll::Ready(match &mut *release {
            Release::Sending { bytes, sent, .. } => {
                let end = bytes.len().min(*sent + CHUNK_BYTES);
                let chunk = Bytes::copy_from_slice(&bytes[*sent..end]);
                *sent = end;
                if end == bytes.len() {
                    *release = Release::Done;
                }
                Some(Ok(chunk))
            }
            Release::Expired => {
                *release = Release::Done;
                Some(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the deadline of the file passed",
                )))
            }
            Release::Done => None,
        })
    }
}

fn transfer_deadline(length: u64) -> Duration {
    let mebibytes = u32::try_from(length.div_ceil(MEBIBYTE)).unwrap_or(u32::MAX);
    TRANSFER_FLOOR.saturating_add(TRANSFER_PER_MEBIBYTE.saturating_mul(mebibytes))
}

/// An incoming request body sent on as it arrives. The lock is never waited
/// for; it only makes the body shareable, as the HTTP client requires.
struct RelayedBody(Mutex<Body>);

impl HttpBody for RelayedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        let body = self
            .get_mut()
            .0
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        Pin::new(body).poll_frame(context)
    }
}

fn identifier(value: &str) -> Result<Uuid, DocumentStoreError> {
    Uuid::parse_str(value).map_err(|_| DocumentStoreError::Unavailable)
}

fn stored_digest(digest: &ContentDigest) -> Result<Digest, DocumentStoreError> {
    Digest::new(digest.as_str()).map_err(|_| DocumentStoreError::Unavailable)
}

fn names_version(version: &DocumentVersionView, file: &ReviewResultFile) -> bool {
    version.id == file.version_id.to_string()
        && version.expected_digest.as_str() == file.digest.as_str()
        && version.media_type == file.media_type
        && version.length == file.byte_size
}

fn task_file_status(status: DocumentStatus) -> ReviewTaskFileStatus {
    match status {
        DocumentStatus::AwaitingContent => ReviewTaskFileStatus::AwaitingContent,
        DocumentStatus::Pending => ReviewTaskFileStatus::Pending,
        DocumentStatus::Ready => ReviewTaskFileStatus::Ready,
        DocumentStatus::Rejected => ReviewTaskFileStatus::Rejected,
        DocumentStatus::Suspended | DocumentStatus::ErasurePending | DocumentStatus::Erased => {
            ReviewTaskFileStatus::Unavailable
        }
    }
}

/// What a refused call means to a person holding a file. Whatever only an
/// operator can correct is logged by its code and answered as unavailable.
fn refused(operation: &'static str, error: &DocumentsClientError) -> DocumentStoreError {
    if let DocumentsClientError::Problem { code, .. } = error {
        match code {
            ProblemCode::DocumentContentTypeNotAllowed
            | ProblemCode::DocumentTooLarge
            | ProblemCode::RequestBodyTooLarge
            | ProblemCode::UploadContentTypeMismatch
            | ProblemCode::UploadDigestMismatch
            | ProblemCode::UploadLengthMismatch => return DocumentStoreError::NotAccepted,
            // Only a reservation carries a key. A key that names another
            // request was used before the operator corrected the document
            // policy or the custodian, and cannot serve the corrected one.
            ProblemCode::ResourceNotFound
            | ProblemCode::IdempotencyExpired
            | ProblemCode::IdempotencyKeyReused
            | ProblemCode::UploadExpired => {
                tracing::warn!(
                    operation,
                    code = code.code(),
                    "the document store no longer has it"
                );
                return DocumentStoreError::Gone;
            }
            ProblemCode::DocumentVersionNotReleasable => return DocumentStoreError::NotReleased,
            ProblemCode::CustodyQuotaExceeded => {
                tracing::error!(
                    operation,
                    code = code.code(),
                    "the document store has no room left for Casework's files; raise \
                     maximumCustodianBytes of the document policy that documentStore.policyId names"
                );
                return DocumentStoreError::Unavailable;
            }
            _ => {}
        }
    }
    if let DocumentsClientError::Protocol {
        failure: DocumentsProtocolFailure::ContentDigest,
        ..
    } = error
    {
        tracing::error!(
            "the document store returned bytes that do not match the file's digest; \
             nothing was released"
        );
    } else {
        tracing::warn!(operation, error = %error, "a document store call did not succeed");
    }
    DocumentStoreError::Unavailable
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// A token source that serves one caller at a time, like the real one, and
    /// answers nobody while it is silent.
    #[derive(Default)]
    struct OneAtATime {
        turn: tokio::sync::Mutex<()>,
        silent: AtomicBool,
    }

    #[async_trait::async_trait]
    impl TokenProvider for OneAtATime {
        async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
            let _turn = self.turn.lock().await;
            if self.silent.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            BearerToken::new("synthetic-token")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_token_endpoint_holds_every_caller_for_one_time_limit() {
        let tokens = Arc::new(OneAtATime::default());
        tokens.silent.store(true, Ordering::Relaxed);
        let store = DocumentStore::new(
            Url::parse("http://127.0.0.1:9/").unwrap(),
            PeerPolicy::from_posture(Posture::Production),
            tokens.clone(),
            "case-files",
            serde_json::from_value(serde_json::json!("casework-service")).unwrap(),
        )
        .unwrap();
        let began = tokio::time::Instant::now();
        let answers = tokio::time::timeout(
            TOKEN_ATTEMPT_TIMEOUT * 4,
            futures::future::join_all((0..3).map(|_| store.token())),
        )
        .await
        .expect("no caller waits for the limit of another one");
        assert!(answers
            .iter()
            .all(|answer| matches!(answer, Err(DocumentStoreError::Unavailable))));
        assert!(began.elapsed() < TOKEN_ATTEMPT_TIMEOUT * 2);

        // The callers who gave up left the source free for the next one.
        tokens.silent.store(false, Ordering::Relaxed);
        assert!(store.token().await.is_ok());
    }
}
