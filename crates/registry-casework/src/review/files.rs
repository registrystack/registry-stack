// SPDX-License-Identifier: Apache-2.0
//! The files a review result may name. The document store keeps the bytes;
//! Casework keeps which exact version belongs to which case, decides who may
//! open it, and asks for its removal once no result needs it.

use std::sync::Arc;

use axum::body::Body;
use registry_platform_audit::AuditKeyHasher;

use super::*;
use crate::document_store::{DocumentStore, DocumentStoreError, OpenedFile, Reservation};
use registry_casework_core::{
    named_slots, read_file_references, NamedFileReference, ReviewFileSlot,
};

/// How many accepted removals are recorded together.
const FILE_ERASURE_BATCH: usize = 100;
const FILE_ERASURE_FIRST_RETRY_SECONDS: i32 = 30;
const FILE_ERASURE_LAST_RETRY_SECONDS: i32 = 3600;
/// The keyed-hash class of a reservation key, scoped by review task.
const RESERVATION_KEY_HASH_CLASS: &str = "casework-review-file-reservation-v1";

/// The file a case holds. `file_id` is the idempotency key of its
/// reservation in the document store.
#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredFile {
    file_id: Uuid,
    file: ReviewResultFile,
}

/// A file someone asks to put on a review task.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewReviewFile {
    pub media_type: String,
    pub length: u64,
    pub digest: ContentDigest,
}

/// Everyone Casework lets open a file. [`readable_file`] is the only place
/// that decides, so a reader is added here and nowhere else.
#[derive(Clone, Copy)]
enum FileReader<'a> {
    /// The person who holds the task now, for the file on that task.
    Holder {
        actor: &'a ActorContext,
        task_id: Uuid,
        slot: Option<&'a ReviewFileSlot>,
        version: Option<Uuid>,
    },
    Supplement {
        actor: &'a ActorContext,
        store: &'a PostgresStore,
        task_id: Uuid,
        followup_id: Uuid,
        version: Uuid,
    },
    /// The system that sent the case, for the file its result names, until
    /// the result expires.
    Producer {
        actor: &'a ActorContext,
        producer: &'a ReviewProducerPolicy,
        request_id: Uuid,
        version: Option<Uuid>,
    },
    /// The person who holds the task now, for the file its sender shows on
    /// it, for as long as that sender may open the file itself.
    ShownTo {
        actor: &'a ActorContext,
        producers: &'a [ReviewProducerPolicy],
        task_id: Uuid,
        version: Option<Uuid>,
    },
}

impl FileReader<'_> {
    fn audit_request(self) -> Value {
        let (actor, identifiers) = match self {
            Self::Holder { actor, task_id, .. }
            | Self::ShownTo { actor, task_id, .. }
            | Self::Supplement { actor, task_id, .. } => (actor, json!({"reviewTaskId": task_id})),
            Self::Producer {
                actor, request_id, ..
            } => (actor, json!({"reviewRequestId": request_id})),
        };
        crate::audit::request_record(
            "review-file-opened",
            Some(actor),
            &actor.profile_id,
            identifiers,
        )
    }
}

/// What the document store said about the file a decision names, asked before
/// the deciding transaction opens. The transaction reads it only after it has
/// answered a repeated decision and checked the holder, so a repeat is
/// answered even while the document store is down.
pub(super) type NamedFile = Option<Result<Vec<Uuid>, ReviewRuntimeError>>;

#[derive(Clone, Debug)]
struct Slot {
    field: String,
    index: i32,
}
impl Slot {
    // Named result slots require visible ASCII. This separate namespace
    // can never be selected by a task file header, result or signature.
    fn followup(request: Uuid, id: Uuid) -> Self {
        Self {
            field: format!(" {request} {id}"),
            index: 0,
        }
    }
    fn exchange(&self) -> Option<(Uuid, Uuid)> {
        let (request, id) = self.field.strip_prefix(' ')?.split_once(' ')?;
        Some((request.parse().ok()?, id.parse().ok()?))
    }

    fn resolve(
        record: &ReviewRequestRecord,
        selector: Option<&ReviewFileSlot>,
    ) -> Result<Self, ReviewRuntimeError> {
        // The authorized holder can still read or give up an attached
        // file when a later release cannot run the rest of the closure.
        // Upload and decision paths separately require a runnable closure.
        let rules = record.policy.document.result_files();
        let multi = named_slots(&rules);
        let (field, index) = match selector {
            Some(selected)
                if rules.iter().any(|rule| {
                    rule.field == selected.field.as_str()
                        && selected.index.get() < rule.maximum_items.unwrap_or(1)
                }) =>
            {
                (selected.field.as_str(), selected.index.get() as i32)
            }
            None if !multi && !rules.is_empty() => ("", 0),
            _ => return Err(ReviewRuntimeError::FileNotAccepted),
        };
        Ok(Self {
            field: if multi { field.into() } else { String::new() },
            index,
        })
    }

    fn from_reference(rules: &[ResultFileRule], reference: &NamedFileReference) -> Self {
        Self {
            field: if named_slots(rules) {
                reference.field.clone()
            } else {
                String::new()
            },
            index: reference.index as i32,
        }
    }

    async fn stored(
        &self,
        tx: &Transaction<'_>,
        task_id: Uuid,
    ) -> Result<Option<StoredFile>, ReviewRuntimeError> {
        stored_file(
            tx,
            "f.task_id=$1 AND f.field_name=$2 AND f.item_index=$3",
            &[&task_id, &self.field, &self.index],
        )
        .await
    }

    async fn release(&self, tx: &Transaction<'_>, task_id: Uuid) -> Result<(), ReviewRuntimeError> {
        release_files(
            tx,
            "task_id=$1 AND field_name=$2 AND item_index=$3",
            &[&task_id, &self.field, &self.index],
        )
        .await
    }
}

/// What still needs the document store.
pub(crate) struct FilesInUse {
    /// Open cases whose stored policy returns or shows a file.
    pub(crate) open: u64,
    /// Settled cases whose result names a file.
    pub(crate) settled: u64,
    /// Removals still to be asked for.
    pub(crate) erasures: u64,
}

impl From<DocumentStoreError> for ReviewRuntimeError {
    fn from(error: DocumentStoreError) -> Self {
        match error {
            DocumentStoreError::Unavailable => Self::FileStoreUnavailable,
            DocumentStoreError::NotAccepted => Self::FileNotAccepted,
            // The document went away under this call: another file replaced
            // it, or it lapsed.
            DocumentStoreError::Gone => Self::FileNotAttached,
            DocumentStoreError::NotReleased => Self::FileNotReady,
        }
    }
}

impl CaseworkService {
    /// The connection that keeps the files of review results.
    #[must_use]
    pub fn with_document_store(mut self, store: Option<DocumentStore>) -> Self {
        self.document_store = store.map(Arc::new);
        self
    }

    fn document_store(&self) -> Result<&DocumentStore, ReviewRuntimeError> {
        self.document_store
            .as_deref()
            .ok_or(ReviewRuntimeError::FileStoreNotConfigured)
    }

    /// A settled case has no holder, so whether its result is still kept is
    /// not told apart from "not found" here.
    async fn preflight_held_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
    ) -> Result<(), ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        let preflight = async {
            // Whoever may not see the task is told nothing else about it.
            let record = self.store.review_request_for_task(task_id).await?;
            let client = self.store.client().await?;
            ensure_review_reviewer_access(&client, &record, actor, Some(task_id), false).await?;
            drop(client);
            self.preflight_review_source(actor, task_id, false, source_profile_id, "")
                .await
        };
        match preflight.await {
            Err(ReviewRuntimeError::ResultExpired) => Err(ReviewRuntimeError::NotFound),
            preflight => preflight.map(drop),
        }
    }

    /// Put a file on a held task. Sending the same file again continues an
    /// upload whose reply was lost. Sending another replaces the first, which
    /// is removed.
    pub async fn attach_review_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        new: &NewReviewFile,
        content: Body,
    ) -> Result<ReviewTaskFile, ReviewRuntimeError> {
        self.attach_review_file_at(actor, task_id, source_profile_id, new, content, None)
            .await
    }

    pub async fn attach_review_file_at(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        new: &NewReviewFile,
        content: Body,
        slot: Option<&ReviewFileSlot>,
    ) -> Result<ReviewTaskFile, ReviewRuntimeError> {
        self.preflight_held_file(actor, task_id, source_profile_id)
            .await?;
        let (current, changes, selected) = self
            .store
            .file_to_continue(actor, task_id, new, slot)
            .await?;
        self.send_to_slot(actor, task_id, new, content, (current, changes, selected))
            .await
    }

    async fn send_to_slot(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        new: &NewReviewFile,
        content: Body,
        (current, changes, selected): (Option<StoredFile>, i64, Slot),
    ) -> Result<ReviewTaskFile, ReviewRuntimeError> {
        let current = current.filter(|current| {
            current.file.digest == new.digest
                && current.file.media_type == new.media_type
                && current.file.byte_size == new.length
        });
        let documents = self.document_store()?;
        let continued = match current {
            Some(current) => reserve(documents, current.file_id, new)
                .await
                .map(|found| found.filter(|found| found.file == current.file))?,
            None => None,
        };
        let reservation = match continued {
            Some(reservation) => reservation,
            None => {
                let turn = documents.reservation_turn().await?;
                let (service, actor, new) = (self.clone(), actor.clone(), new.clone());
                let taken = crate::http::detached(async move {
                    let _turn = turn;
                    service
                        .take_reservation(&actor, task_id, changes, &new, &selected)
                        .await
                })
                .await
                .unwrap_or(Err(ReviewRuntimeError::FileStoreUnavailable));
                if matches!(taken, Err(ReviewRuntimeError::FileNotAttached)) {
                    drain(content).await;
                    return Err(ReviewRuntimeError::FileNotAttached);
                }
                taken?
            }
        };
        let status = if reservation.status == ReviewTaskFileStatus::AwaitingContent {
            documents.send(&reservation, content).await?
        } else {
            drain(content).await;
            reservation.status
        };
        Ok(ReviewTaskFile {
            file: reservation.file,
            status,
        })
    }

    pub async fn attach_supplement(
        &self,
        actor: &ActorContext,
        request: Uuid,
        id: Uuid,
        new: &NewReviewFile,
        content: Body,
    ) -> Result<ReviewTaskFile, ReviewRuntimeError> {
        let mut client = self.store.client().await?;
        let tx = client.transaction().await?;
        let (_, task) = supplement_slot(
            &self.store,
            &tx,
            actor,
            request,
            id,
            &new.media_type,
            new.length,
        )
        .await?;
        let slot = Slot::followup(request, id);
        let current = slot.stored(&tx, task).await?;
        let changes = file_changes(&tx, request, task).await?;
        tx.commit().await?;
        drop(client);
        let reply = self
            .send_to_slot(actor, task, new, content, (current, changes, slot))
            .await?;
        let mut client = self.store.client().await?;
        let tx = client.transaction().await?;
        supplement_slot(
            &self.store,
            &tx,
            actor,
            request,
            id,
            &new.media_type,
            new.length,
        )
        .await?;
        check_supplement(&tx, task, id, &reply.file).await?;
        tx.commit().await?;
        Ok(reply)
    }

    pub(super) async fn verify_supplement(
        &self,
        file: &ReviewResultFile,
    ) -> Result<(), ReviewRuntimeError> {
        if self.document_store()?.status(file).await? != ReviewTaskFileStatus::Ready {
            return Err(ReviewRuntimeError::FileNotReady);
        }
        Ok(())
    }

    pub async fn open_supplement(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        followup_id: Uuid,
        version: Uuid,
    ) -> Result<OpenedFile, ReviewRuntimeError> {
        self.preflight_held_file(actor, task_id, None).await?;
        self.open_file(FileReader::Supplement {
            actor,
            task_id,
            store: &self.store,
            followup_id,
            version,
        })
        .await
    }

    /// Reserve a place for `new` and name its document on the task before any
    /// byte is sent, so a file that arrives is never one Casework does not
    /// know of. A reservation the case does not take is given up.
    ///
    /// This runs apart from the request, so a sender who leaves cannot stop it
    /// halfway. It reads no byte of the file, and every call to the token
    /// endpoint, the document store, the audit and the database has its own
    /// time limit.
    /// A stop of Casework waits, within the shutdown grace, for the steps that
    /// run when it begins. A reservation that a stop or a kill still cuts off
    /// lapses when its upload window ends, if the same file does not find it
    /// again before.
    async fn take_reservation(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        changes: i64,
        new: &NewReviewFile,
        slot: &Slot,
    ) -> Result<Reservation, ReviewRuntimeError> {
        let documents = self.document_store()?;
        let identifiers = self.store.audit_identifiers()?;
        let key = reservation_key_for_slot(&identifiers, actor, task_id, changes, new, slot)?;
        for file_id in [key, Uuid::new_v4()] {
            if let Some(reservation) = reserve(documents, file_id, new).await? {
                match self
                    .store
                    .put_review_file(actor, task_id, file_id, changes, &reservation.file, slot)
                    .await
                {
                    Ok(true) => return Ok(reservation),
                    Ok(false) => {}
                    Err(error) => {
                        let document_id = reservation.file.document_id;
                        if let Err(failure) =
                            self.store.give_up_reservation(task_id, document_id).await
                        {
                            tracing::warn!(
                                error = %failure,
                                "a reservation no case took could not be listed for removal; \
                                 it lapses when its upload window ends"
                            );
                        }
                        return Err(error);
                    }
                }
            }
            // The key is spent on a reservation that lapsed, was given up
            // before the case named it, or was made with another document
            // policy or custodian.
            tracing::warn!("the reservation of a file can no longer be used");
        }
        Err(ReviewRuntimeError::FileStoreUnavailable)
    }

    /// Wait for the reservations whose request may be gone already.
    pub(crate) async fn file_reservations_ended(&self) {
        if let Some(documents) = &self.document_store {
            documents.reservations_ended().await;
        }
    }

    /// The file on a held task and where it stands.
    pub async fn review_task_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
    ) -> Result<ReviewTaskFile, ReviewRuntimeError> {
        self.review_task_file_at(actor, task_id, source_profile_id, None)
            .await
    }

    pub async fn review_task_file_at(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        slot: Option<&ReviewFileSlot>,
    ) -> Result<ReviewTaskFile, ReviewRuntimeError> {
        self.preflight_held_file(actor, task_id, source_profile_id)
            .await?;
        let reader = FileReader::Holder {
            actor,
            task_id,
            slot,
            version: None,
        };
        let (_, stored) = self.store.find_readable_file(reader).await?;
        let status = self.document_store()?.status(&stored.file).await?;
        Ok(ReviewTaskFile {
            file: stored.file,
            status,
        })
    }

    /// Take the file off a held task and have it removed. A task without a
    /// file is already in the state asked for.
    pub async fn remove_review_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
    ) -> Result<(), ReviewRuntimeError> {
        self.remove_review_file_at(actor, task_id, source_profile_id, None)
            .await
    }

    pub async fn remove_review_file_at(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        slot: Option<&ReviewFileSlot>,
    ) -> Result<(), ReviewRuntimeError> {
        self.preflight_held_file(actor, task_id, source_profile_id)
            .await?;
        self.store.remove_review_file(actor, task_id, slot).await
    }

    /// Open the file on a task its caller holds.
    pub async fn open_review_task_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
    ) -> Result<OpenedFile, ReviewRuntimeError> {
        self.open_review_task_file_at(actor, task_id, source_profile_id, None)
            .await
    }

    pub async fn open_review_task_file_at(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        version: Option<Uuid>,
    ) -> Result<OpenedFile, ReviewRuntimeError> {
        self.preflight_held_file(actor, task_id, source_profile_id)
            .await?;
        self.open_file(FileReader::Holder {
            actor,
            task_id,
            slot: None,
            version,
        })
        .await
    }

    /// Open the file of an earlier result that the sender shows on a task its
    /// caller holds.
    pub async fn open_review_task_context_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
    ) -> Result<OpenedFile, ReviewRuntimeError> {
        self.open_review_task_context_file_at(actor, task_id, source_profile_id, None)
            .await
    }

    pub async fn open_review_task_context_file_at(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        version: Option<Uuid>,
    ) -> Result<OpenedFile, ReviewRuntimeError> {
        self.preflight_held_file(actor, task_id, source_profile_id)
            .await?;
        self.open_file(FileReader::ShownTo {
            actor,
            producers: &self.project.trusted_producers,
            task_id,
            version,
        })
        .await
    }

    /// Open the file a result names, for the producer of that result.
    pub async fn open_review_result_file(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
    ) -> Result<OpenedFile, ReviewRuntimeError> {
        self.open_review_result_file_at(actor, request_id, None)
            .await
    }

    pub async fn open_review_result_file_at(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        version: Option<Uuid>,
    ) -> Result<OpenedFile, ReviewRuntimeError> {
        let admission = self.producer_for_actor(actor)?;
        self.open_file(FileReader::Producer {
            actor,
            producer: &admission.producer,
            request_id,
            version,
        })
        .await
    }

    /// Release one file to one reader. The reader is checked before the
    /// document store is asked and again when the release is recorded, so a
    /// person who lost the task meanwhile gets nothing. The bytes leave only
    /// after they match the digest and the audit holds the release.
    async fn open_file(&self, reader: FileReader<'_>) -> Result<OpenedFile, ReviewRuntimeError> {
        let mut audit = self.store.begin_audit(reader.audit_request()).await?;
        let (_, stored) = self.store.find_readable_file(reader).await?;
        let opened = self.document_store()?.open(&stored.file).await?;

        let mut client = self.store.client().await?;
        let transaction = client.transaction().await?;
        let (request_id, current) = readable_file(&transaction, reader).await?;
        if current != stored {
            return Err(ReviewRuntimeError::NotFound);
        }
        let mut record = reader.audit_request();
        record["reviewRequestId"] = json!(request_id);
        record["documentId"] = json!(stored.file.document_id);
        record["documentVersionId"] = json!(stored.file.version_id);
        audit.record(Uuid::new_v4(), record)?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(opened)
    }

    /// Ask the document store about the file a decision names.
    pub(super) async fn check_named_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        decision: &DecisionKind,
    ) -> Result<NamedFile, ReviewRuntimeError> {
        let data = match decision {
            DecisionKind::Answer {
                result: Some(data), ..
            }
            | DecisionKind::Reject {
                result: Some(data), ..
            }
            | DecisionKind::ChangesRequested {
                result: Some(data), ..
            }
            | DecisionKind::ApproveForm { result: data, .. } => data,
            _ => return Ok(None),
        };
        let record = self.store.review_request_for_task(task_id).await?;
        let Some(policy) = record.policy.readable() else {
            return Ok(None);
        };
        let Ok(named) = read_file_references(&policy.result_files(), data) else {
            // The schema check in the transaction reports the invalid field.
            return Ok(None);
        };
        if named.is_empty() {
            return Ok(None);
        }
        let mut checked = Vec::new();
        for reference in named {
            match self.ready_file(actor, task_id, &reference.file).await {
                Ok(id) => checked.push(id),
                Err(error) => return Ok(Some(Err(error))),
            }
        }
        Ok(Some(Ok(checked)))
    }

    async fn ready_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        named: &ReviewResultFile,
    ) -> Result<Uuid, ReviewRuntimeError> {
        let reader = FileReader::Holder {
            actor,
            task_id,
            slot: None,
            version: Some(named.version_id),
        };
        let stored = match self.store.find_readable_file(reader).await {
            Ok((_, stored)) if stored.file == *named => stored,
            Ok(_) | Err(ReviewRuntimeError::NotFound) => {
                return Err(ReviewRuntimeError::FileNotAttached)
            }
            Err(error) => return Err(error),
        };
        match self.document_store()?.status(&stored.file).await? {
            ReviewTaskFileStatus::Ready => Ok(stored.file_id),
            ReviewTaskFileStatus::AwaitingContent
            | ReviewTaskFileStatus::Pending
            | ReviewTaskFileStatus::Rejected
            | ReviewTaskFileStatus::Unavailable => Err(ReviewRuntimeError::FileNotReady),
        }
    }

    /// Ask the document store to remove the files no case needs. A removal it
    /// does not accept stays listed and is asked for again, at growing
    /// intervals of up to an hour. Returns how many were accepted.
    pub async fn erase_released_review_files(&self) -> Result<u64, ReviewRuntimeError> {
        self.erase_released_review_files_until(MaintenanceStop::default())
            .await
    }

    /// The same, until nothing is due, `stop` is requested or the document
    /// store gives no usable answer. A document the store does not know does
    /// not end the pass.
    pub(crate) async fn erase_released_review_files_until(
        &self,
        stop: MaintenanceStop<'_>,
    ) -> Result<u64, ReviewRuntimeError> {
        let mut erased = 0;
        let mut usable = true;
        while usable && !stop.requested() {
            let mut accepted = Vec::new();
            let mut waiting = 0_usize;
            while usable && accepted.len() < FILE_ERASURE_BATCH && !stop.requested() {
                let Some(document_id) = self.store.claim_file_erasure().await? else {
                    break;
                };
                let answer = match &self.document_store {
                    Some(documents) => tokio::select! {
                        biased;
                        () = stop.wait() => break,
                        answer = documents.erase(document_id) => answer,
                    },
                    None => Err(DocumentStoreError::Unavailable),
                };
                match answer {
                    Ok(()) => accepted.push(document_id),
                    Err(error) => {
                        waiting += 1;
                        usable = error != DocumentStoreError::Unavailable;
                    }
                }
            }
            if waiting > 0 {
                tracing::warn!(
                    waiting,
                    configured = self.document_store.is_some(),
                    "the document store did not accept every file deletion; Casework will ask again"
                );
            }
            if accepted.is_empty() {
                break;
            }
            erased += self.store.finish_file_erasures(&accepted).await?;
        }
        Ok(erased)
    }
}

/// The key under which `actor` reserves a place for `new` on a task whose file
/// changed `changes` times. Casework saves nothing before Document Store
/// answers, so the same upload sent again has to arrive at the same key to
/// find a reservation whose reply was lost.
///
/// The task, the person and the file keep every other upload apart. The count
/// moves with each file the task takes or gives up, so a key never leads back
/// to a document the task once named and that may wait for its removal.
///
/// Document Store keeps a digest of the key after the file is erased. The hash
/// is keyed with the audit secret, so nobody can confirm there which file,
/// person or task a key stands for. A new secret only makes new keys.
#[cfg(test)]
fn reservation_key(
    identifiers: &AuditKeyHasher,
    actor: &ActorContext,
    task_id: Uuid,
    changes: i64,
    new: &NewReviewFile,
) -> Result<Uuid, ReviewRuntimeError> {
    reservation_key_for_slot(
        identifiers,
        actor,
        task_id,
        changes,
        new,
        &Slot {
            field: String::new(),
            index: 0,
        },
    )
}

fn reservation_key_for_slot(
    identifiers: &AuditKeyHasher,
    actor: &ActorContext,
    task_id: Uuid,
    changes: i64,
    new: &NewReviewFile,
    slot: &Slot,
) -> Result<Uuid, ReviewRuntimeError> {
    let upload = serde_json::to_string(&(
        actor.principal.issuer.as_str(),
        actor.principal.subject.as_str(),
        changes,
        new.digest.as_str(),
        new.media_type.as_str(),
        new.length,
    ))
    .map_err(|_| ReviewRuntimeError::Invalid)?;
    let upload = if slot.field.is_empty() {
        upload
    } else {
        serde_json::to_string(&("slot", &slot.field, slot.index, upload))?
    };
    let hash = identifiers
        .audit_reference_hash(RESERVATION_KEY_HASH_CLASS, &task_id.to_string(), &upload)
        .map_err(|_| ReviewRuntimeError::Invalid)?;
    let bits = hash
        .rsplit(':')
        .next()
        .and_then(|digits| digits.get(..32))
        .and_then(|digits| u128::from_str_radix(digits, 16).ok())
        .ok_or(ReviewRuntimeError::Corrupt)?;
    Ok(uuid::Builder::from_u128(bits)
        .with_variant(uuid::Variant::RFC4122)
        .with_version(uuid::Version::Custom)
        .into_uuid())
}

/// The reservation of `file_id`, or `None` when it can no longer lead to a
/// ready file and the caller has to start again.
async fn reserve(
    documents: &DocumentStore,
    file_id: Uuid,
    new: &NewReviewFile,
) -> Result<Option<Reservation>, ReviewRuntimeError> {
    match documents
        .reserve(file_id, &new.media_type, new.length, &new.digest)
        .await
    {
        Ok(reservation) if reservation.can_become_ready() => Ok(Some(reservation)),
        Ok(_) | Err(DocumentStoreError::Gone) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Read a body that is not sent on, so the sender finishes its request and
/// reads the answer instead of a closed connection. The route bounds its
/// length.
async fn drain(content: Body) {
    use futures::StreamExt as _;
    let mut content = content.into_data_stream();
    while let Some(Ok(_)) = content.next().await {}
}

impl PostgresStore {
    /// The file already on the task and how often its file changed, after
    /// checking that the caller holds the task, that the case can continue and
    /// that its policy accepts the new file.
    async fn file_to_continue(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        new: &NewReviewFile,
        selector: Option<&ReviewFileSlot>,
    ) -> Result<(Option<StoredFile>, i64, Slot), ReviewRuntimeError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let record = held_task(&transaction, actor, task_id).await?;
        record.ensure_continues(&self.current_configuration()?)?;
        let slot = Slot::resolve(&record, selector)?;
        ensure_accepted(&record, &new.media_type, new.length, &slot)?;
        let current = slot.stored(&transaction, task_id).await?;
        let changes = file_changes(&transaction, record.request_id, task_id).await?;
        transaction.commit().await?;
        Ok((current, changes, slot))
    }

    /// Name `file` on the task whose file had changed `changes` times when it
    /// was reserved. Another upload that did the same first leaves nothing to
    /// do. After any other change the document may already wait for its
    /// removal, so it is not named. `false` when it waits because an upload
    /// that shared it gave it up: the file needs another document. A document
    /// whose removal has just been accepted is no longer listed and can still
    /// be named here. It never had content, so the document store refuses the
    /// upload, no result can name it, and sending the file again replaces it.
    async fn put_review_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        file_id: Uuid,
        changes: i64,
        file: &ReviewResultFile,
        slot: &Slot,
    ) -> Result<bool, ReviewRuntimeError> {
        let event = crate::audit::request_record(
            "review-file-attached",
            Some(actor),
            &actor.profile_id,
            json!({"reviewTaskId": task_id}),
        );
        let mut audit = self.begin_audit(event.clone()).await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let record = if let Some((request, id)) = slot.exchange() {
            let (record, task) = supplement_slot(
                self,
                &transaction,
                actor,
                request,
                id,
                &file.media_type,
                file.byte_size,
            )
            .await?;
            if task != task_id {
                return Err(ReviewRuntimeError::NotFound);
            }
            record
        } else {
            let record = held_task(&transaction, actor, task_id).await?;
            record.ensure_continues(&self.current_configuration()?)?;
            ensure_accepted(&record, &file.media_type, file.byte_size, slot)?;
            record
        };
        let current = slot.stored(&transaction, task_id).await?;
        if current.is_some_and(|current| current.file_id == file_id && current.file == *file) {
            audit.record_outcome(crate::audit::AuditOutcome::Unchanged);
            audit.commit(transaction).await?.settle(client).await?;
            return Ok(true);
        }
        if file_changes(&transaction, record.request_id, task_id).await? != changes {
            return Err(ReviewRuntimeError::FileNotAttached);
        }
        if waits_for_removal(&transaction, file.document_id).await? {
            audit.record_outcome(crate::audit::AuditOutcome::Unchanged);
            audit.commit(transaction).await?.settle(client).await?;
            return Ok(false);
        }
        slot.release(&transaction, task_id).await?;
        let length = i64::try_from(file.byte_size).map_err(|_| ReviewRuntimeError::Invalid)?;
        transaction
            .execute(
                "INSERT INTO casework_review_files(
                    file_id,request_id,task_id,document_id,version_id,digest,media_type,length,field_name,item_index)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                &[
                    &file_id,
                    &record.request_id,
                    &task_id,
                    &file.document_id,
                    &file.version_id,
                    &file.digest.as_str(),
                    &file.media_type,
                    &length,&slot.field,&slot.index,
                ],
            )
            .await?;
        let event_id =
            record_file_history(&transaction, &record, task_id, actor, "task-file-attached")
                .await?;
        audit.record(event_id, file_event(event, record.request_id, file))?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(true)
    }

    /// List the document of a reservation the case did not take for removal,
    /// so it stops counting against the quota in the document store. Two
    /// uploads of one file share a reservation, so a document that a case
    /// names stays. Whoever names or gives up a file locks the request first:
    /// the other upload has either finished here or finds the document listed.
    async fn give_up_reservation(
        &self,
        task_id: Uuid,
        document_id: Uuid,
    ) -> Result<(), ReviewRuntimeError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        transaction
            .query_opt(
                "SELECT 1 FROM casework_review_requests
                  WHERE request_id=(SELECT request_id FROM casework_review_tasks WHERE task_id=$1)
                  FOR UPDATE",
                &[&task_id],
            )
            .await?;
        // A statement of its own, so it sees what the lock waited for.
        transaction
            .execute(
                "INSERT INTO casework_review_file_erasures(document_id)
                 SELECT $1::uuid WHERE NOT EXISTS(
                     SELECT 1 FROM casework_review_files WHERE document_id=$1)
                 ON CONFLICT (document_id) DO NOTHING",
                &[&document_id],
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn remove_review_file(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        selector: Option<&ReviewFileSlot>,
    ) -> Result<(), ReviewRuntimeError> {
        let event = crate::audit::request_record(
            "review-file-removed",
            Some(actor),
            &actor.profile_id,
            json!({"reviewTaskId": task_id}),
        );
        let mut audit = self.begin_audit(event.clone()).await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let record = held_task(&transaction, actor, task_id).await?;
        // A holder removing the single legacy file when the policy takes
        // none has already achieved the requested state. Do not select or
        // remove any supplementary file in its place.
        if selector.is_none() && record.policy.document.result_files().is_empty() {
            audit.record_outcome(crate::audit::AuditOutcome::Unchanged);
            audit.commit(transaction).await?.settle(client).await?;
            return Ok(());
        }
        let slot = Slot::resolve(&record, selector)?;
        match slot.stored(&transaction, task_id).await? {
            Some(stored) => {
                slot.release(&transaction, task_id).await?;
                let event_id =
                    record_file_history(&transaction, &record, task_id, actor, "task-file-removed")
                        .await?;
                audit.record(event_id, file_event(event, record.request_id, &stored.file))?;
            }
            None => audit.record_outcome(crate::audit::AuditOutcome::Unchanged),
        }
        audit.commit(transaction).await?.settle(client).await?;
        Ok(())
    }

    async fn find_readable_file(
        &self,
        reader: FileReader<'_>,
    ) -> Result<(Uuid, StoredFile), ReviewRuntimeError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let found = readable_file(&transaction, reader).await?;
        transaction.commit().await?;
        Ok(found)
    }

    /// The removal that has been due the longest. It is put off before it is
    /// asked for, so a second replica does not ask at the same time and a
    /// failure needs no further write.
    async fn claim_file_erasure(&self) -> Result<Option<Uuid>, ReviewRuntimeError> {
        let client = self.client().await?;
        Ok(client
            .query_opt(
                "UPDATE casework_review_file_erasures e
                    SET attempts=e.attempts+1,
                        next_attempt_at=transaction_timestamp()
                          + LEAST($1::int4 * (2 ^ LEAST(e.attempts,10))::int4,$2::int4)
                            * interval '1 second'
                  WHERE e.document_id=(
                      SELECT document_id FROM casework_review_file_erasures
                       WHERE next_attempt_at<=transaction_timestamp()
                       ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED)
                  RETURNING e.document_id",
                &[
                    &FILE_ERASURE_FIRST_RETRY_SECONDS,
                    &FILE_ERASURE_LAST_RETRY_SECONDS,
                ],
            )
            .await?
            .map(|row| row.get(0)))
    }

    async fn finish_file_erasures(&self, accepted: &[Uuid]) -> Result<u64, ReviewRuntimeError> {
        if accepted.is_empty() {
            return Ok(0);
        }
        let mut audit = self.begin_background_audit().await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let erased = transaction
            .execute(
                "DELETE FROM casework_review_file_erasures WHERE document_id=ANY($1)",
                &[&accepted],
            )
            .await?;
        audit.record(
            Uuid::new_v4(),
            crate::audit::request_record(
                "review-files-erased",
                None,
                "system:review-retention",
                json!({"erasedCount": erased}),
            ),
        )?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(erased)
    }
}

fn file_event(mut event: Value, request_id: Uuid, file: &ReviewResultFile) -> Value {
    event["reviewRequestId"] = json!(request_id);
    event["documentId"] = json!(file.document_id);
    event["documentVersionId"] = json!(file.version_id);
    event
}

async fn supplement_slot(
    store: &PostgresStore,
    tx: &Transaction<'_>,
    actor: &ActorContext,
    request: Uuid,
    id: Uuid,
    media: &str,
    length: u64,
) -> Result<(ReviewRequestRecord, Uuid), ReviewRuntimeError> {
    let (record, controls) = followups::applicant(store, tx, actor, request).await?;
    let (task, entry) = followups::question(tx, &record, &controls, id).await?;
    if entry.reply.is_some() {
        return Err(ReviewRuntimeError::ReviewAskNotOpen);
    }
    if !entry.input.accepts_file(media, length) {
        return Err(ReviewRuntimeError::FileNotAccepted);
    }
    Ok((record, task))
}

/// Declining an optional file closes the last use of any unoffered draft.
/// Queue its removal in the same transaction, before recording the reply.
pub(super) async fn discard_supplement(
    tx: &Transaction<'_>,
    record: &ReviewRequestRecord,
    task_id: Uuid,
    followup_id: Uuid,
    actor: &ActorContext,
    audit: &mut crate::audit::AuditOperation,
) -> Result<(), ReviewRuntimeError> {
    let slot = Slot::followup(record.request_id, followup_id);
    if let Some(stored) = slot.stored(tx, task_id).await? {
        slot.release(tx, task_id).await?;
        let event = crate::audit::request_record(
            "review-file-removed",
            Some(actor),
            &actor.profile_id,
            json!({"reviewTaskId":task_id}),
        );
        let id = record_file_history(tx, record, task_id, actor, "task-file-removed").await?;
        audit.record(id, file_event(event, record.request_id, &stored.file))?;
    }
    Ok(())
}

pub(super) async fn check_supplement(
    tx: &Transaction<'_>,
    task: Uuid,
    id: Uuid,
    file: &ReviewResultFile,
) -> Result<Uuid, ReviewRuntimeError> {
    let row = tx
        .query_one(
            "SELECT request_id FROM casework_review_followups WHERE task_id=$1 AND followup_id=$2",
            &[&task, &id],
        )
        .await?;
    Slot::followup(row.get(0), id)
        .stored(tx, task)
        .await?
        .filter(|s| s.file == *file)
        .map(|s| s.file_id)
        .ok_or(ReviewRuntimeError::FileNotAttached)
}

fn ensure_accepted(
    record: &ReviewRequestRecord,
    media_type: &str,
    length: u64,
    slot: &Slot,
) -> Result<(), ReviewRuntimeError> {
    record
        .policy
        .closure()?
        .result_files()
        .iter()
        .any(|rule| {
            (slot.field.is_empty() || rule.field == slot.field)
                && slot.index < rule.maximum_items.unwrap_or(1) as i32
                && rule.accepts(media_type, length)
        })
        .then_some(())
        .ok_or(ReviewRuntimeError::FileNotAccepted)
}

/// Lock the request and the task, and refuse everyone but the person who
/// holds the task now.
pub(super) async fn held_task(
    transaction: &Transaction<'_>,
    actor: &ActorContext,
    task_id: Uuid,
) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
    let request_id = transaction
        .query_opt(
            "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
            &[&task_id],
        )
        .await?
        .ok_or(ReviewRuntimeError::NotFound)?
        .get::<_, Uuid>(0);
    let record = load_request_by_id(transaction, request_id, true).await?;
    ensure_review_result_retained(&record)?;
    let held = transaction
        .query_opt(
            "SELECT state='claimed' AND holder_issuer=$2 AND holder_subject=$3
             FROM casework_review_tasks WHERE task_id=$1 FOR UPDATE",
            &[&task_id, &actor.principal.issuer, &actor.principal.subject],
        )
        .await?
        .ok_or(ReviewRuntimeError::NotFound)?
        .get::<_, Option<bool>>(0);
    ensure_review_reviewer_access(transaction, &record, actor, Some(task_id), true).await?;
    if held != Some(true) {
        return Err(ReviewRuntimeError::TaskNotHeld);
    }
    Ok(record)
}

/// The file `reader` may open now and the case it belongs to. Every other
/// answer, whether the file is missing or merely someone else's, is the same
/// "not found".
async fn readable_file(
    transaction: &Transaction<'_>,
    reader: FileReader<'_>,
) -> Result<(Uuid, StoredFile), ReviewRuntimeError> {
    let (request_id, file) = match reader {
        FileReader::Holder {
            actor,
            task_id,
            slot,
            version,
        } => {
            let record = task_held_by(transaction, actor, task_id).await?;
            let file = if let Some(version) = version {
                // A signing reviewer may inspect exactly the versions already
                // agreed in their stage. No sibling's drafts are accessible.
                let current = stored_file(
                    transaction,
                    "f.task_id=$1 AND f.version_id=$2 AND f.field_name NOT LIKE ' %'",
                    &[&task_id, &version],
                )
                .await?;
                if current.is_some() {
                    current
                } else {
                    signed_file(transaction, &record, task_id, version).await?
                }
            } else {
                match Slot::resolve(&record, slot) {
                    Ok(slot) => slot.stored(transaction, task_id).await?,
                    Err(ReviewRuntimeError::FileNotAccepted) => None,
                    Err(error) => return Err(error),
                }
            };
            (record.request_id, file)
        }
        FileReader::Supplement {
            actor,
            task_id,
            store,
            followup_id,
            version,
        } => {
            let record = task_held_by(transaction, actor, task_id).await?;
            let controls = followups::active(store, transaction, &record).await?;
            let (owning_task, entry) =
                followups::question(transaction, &record, &controls, followup_id).await?;
            let Some(FollowUpReply::File { file }) = entry.reply else {
                return Err(ReviewRuntimeError::NotFound);
            };
            if owning_task != task_id || file.version_id != version {
                return Err(ReviewRuntimeError::NotFound);
            }
            let stored = Slot::followup(record.request_id, followup_id)
                .stored(transaction, task_id)
                .await?;
            (record.request_id, stored.filter(|s| s.file == file))
        }
        FileReader::Producer {
            producer,
            request_id,
            version,
            ..
        } => {
            let record = load_request(transaction, producer, request_id, true).await?;
            (
                request_id,
                result_file(transaction, &record, version).await?,
            )
        }
        FileReader::ShownTo {
            actor,
            producers,
            task_id,
            version,
        } => {
            let record = task_held_by(transaction, actor, task_id).await?;
            let file = shown_file(transaction, &record, producers, version).await?;
            (record.request_id, file)
        }
    };
    file.map(|file| (request_id, file))
        .ok_or(ReviewRuntimeError::NotFound)
}

/// [`held_task`] for a reader, who is not told why a task shows no file.
async fn task_held_by(
    transaction: &Transaction<'_>,
    actor: &ActorContext,
    task_id: Uuid,
) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
    match held_task(transaction, actor, task_id).await {
        Err(ReviewRuntimeError::TaskNotHeld | ReviewRuntimeError::ResultExpired) => {
            Err(ReviewRuntimeError::NotFound)
        }
        record => record,
    }
}

/// The file the sender of `record` shows on it, if that sender may open the
/// file now. Only the property the policy marks counts, and only a file that
/// a retained result of the same sender names. Showing a file does not make
/// it a file of this case, so it opens nothing further.
async fn shown_file(
    transaction: &Transaction<'_>,
    record: &ReviewRequestRecord,
    producers: &[ReviewProducerPolicy],
    version: Option<Uuid>,
) -> Result<Option<StoredFile>, ReviewRuntimeError> {
    let Some(registry_casework_core::ReviewContext::Submitted { snapshot }) = &record.context
    else {
        return Ok(None);
    };
    let shown = selected_reference(&record.policy.closure()?.shown_files(), snapshot, version)?;
    let sender = producers
        .iter()
        .find(|producer| ensure_review_producer_access(record, producer).is_ok());
    let (Some(shown), Some(sender)) = (shown, sender) else {
        return Ok(None);
    };
    let Some(row) = transaction
        .query_opt(
            "SELECT request_id FROM casework_review_files WHERE document_id=$1",
            &[&shown.document_id],
        )
        .await?
    else {
        return Ok(None);
    };
    // The earlier case is read without a lock, so an opening never holds two
    // cases at once.
    let earlier = load_request(transaction, sender, row.get(0), false).await?;
    match result_file(transaction, &earlier, Some(shown.version_id)).await {
        Err(ReviewRuntimeError::ResultExpired) => Ok(None),
        file => Ok(file?.filter(|stored| stored.file == shown)),
    }
}

/// The first prior signature under the same stage and request. The caller
/// must hold this request and have checked the holder of the active task.
pub(super) async fn held_form(
    store: &PostgresStore,
    actor: &ActorContext,
    task_id: Uuid,
) -> Result<Option<SignedReviewForm>, ReviewRuntimeError> {
    let mut client = store.client().await?;
    let tx = client.transaction().await?;
    let record = task_held_by(&tx, actor, task_id).await?;
    record.ensure_continues(&store.current_configuration()?)?;
    let Some((_, outcome, result)) = prior_signature(&tx, record.request_id, task_id).await? else {
        return Ok(None);
    };
    let signed = SignedReviewForm { outcome, result };
    if !signed.check(record.policy.closure()?, record.result_constraints.as_ref()) {
        return Err(ReviewRuntimeError::Corrupt);
    }
    tx.commit().await?;
    Ok(Some(signed))
}

async fn prior_signature(
    tx: &Transaction<'_>,
    request_id: Uuid,
    task_id: Uuid,
) -> Result<Option<(Uuid, String, Value)>, ReviewRuntimeError> {
    tx.query_opt(
        "SELECT d.task_id,d.outcome,d.approval_form FROM casework_review_decisions d
         JOIN casework_review_tasks t ON t.task_id=$2 AND t.request_id=d.request_id
          AND t.stage_index=d.stage_index
         WHERE d.request_id=$1 AND d.decision='approve' AND d.approval_form IS NOT NULL
         ORDER BY d.decided_at,d.decision_id LIMIT 1",
        &[&request_id, &task_id],
    )
    .await?
    .map(|row| {
        Ok((
            row.get(0),
            row.get::<_, Option<String>>(1)
                .ok_or(ReviewRuntimeError::Corrupt)?,
            row.get(2),
        ))
    })
    .transpose()
}

async fn signed_file(
    tx: &Transaction<'_>,
    record: &ReviewRequestRecord,
    task_id: Uuid,
    version: Uuid,
) -> Result<Option<StoredFile>, ReviewRuntimeError> {
    let Some((author, _, form)) = prior_signature(tx, record.request_id, task_id).await? else {
        return Ok(None);
    };
    let rules = record.policy.closure()?.result_files();
    let named = read_file_references(&rules, &form).map_err(corrupt_file_reference)?;
    let Some(reference) = named.iter().find(|r| r.file.version_id == version) else {
        return Ok(None);
    };
    let slot = Slot::from_reference(&rules, reference);
    Ok(slot
        .stored(tx, author)
        .await?
        .filter(|stored| stored.file == reference.file))
}

// The field name in a stored answer belongs to the protected review.
fn corrupt_file_reference(_private_field: String) -> ReviewRuntimeError {
    ReviewRuntimeError::Corrupt
}

fn selected_reference(
    rules: &[ResultFileRule],
    values: &Value,
    version: Option<Uuid>,
) -> Result<Option<ReviewResultFile>, ReviewRuntimeError> {
    if version.is_none() && named_slots(rules) {
        return Ok(None);
    }
    let references = read_file_references(rules, values).map_err(corrupt_file_reference)?;
    Ok(references
        .into_iter()
        .map(|r| r.file)
        .find(|file| version.is_none_or(|v| v == file.version_id)))
}

/// A file the retained result of `record` names. Multiple slots never imply
/// a default file, even when only one optional slot was filled.
async fn result_file(
    transaction: &Transaction<'_>,
    record: &ReviewRequestRecord,
    version: Option<Uuid>,
) -> Result<Option<StoredFile>, ReviewRuntimeError> {
    let rules = record.policy.document.result_files();
    if rules.is_empty() || record.lifecycle == ReviewRequestLifecycle::Reviewing {
        return Ok(None);
    }
    ensure_review_result_retained(record)?;
    let Some(data) = load_result(transaction, record).await?.result else {
        return Ok(None);
    };
    let Some(named) = selected_reference(&rules, &data, version)? else {
        return Ok(None);
    };
    Ok(stored_file(
        transaction,
        "f.request_id=$1 AND f.document_id=$2",
        &[&record.request_id, &named.document_id],
    )
    .await?
    .filter(|stored| stored.file == named))
}

/// Check custody under the same lock as the decision. A later signer can
/// reference the exact first signer's slots but cannot adopt another upload.
pub(super) async fn ensure_named_file(
    tx: &Transaction<'_>,
    record: &ReviewRequestRecord,
    task_id: Uuid,
    result: Option<&Value>,
    signing: bool,
    checked: NamedFile,
) -> Result<(), ReviewRuntimeError> {
    let Some(result) = result else { return Ok(()) };
    let rules = record.policy.closure()?.result_files();
    let named = read_file_references(&rules, result)
        .map_err(|_unmatched_field| ReviewRuntimeError::FileNotAttached)?;
    if named.is_empty() {
        return Ok(());
    }
    let checked = checked.ok_or(ReviewRuntimeError::FileNotAttached)??;
    if named.len() != checked.len() {
        return Err(ReviewRuntimeError::FileNotAttached);
    }
    // Only another signature can reuse the earlier signer's files.
    // A counterproposal must name the current holder's own uploads.
    let owner = if signing {
        match prior_signature(tx, record.request_id, task_id).await? {
            Some((author, _, form)) if form == *result => author,
            Some(_) => return Err(ReviewRuntimeError::FileNotAttached),
            None => task_id,
        }
    } else {
        task_id
    };
    for (reference, id) in named.iter().zip(checked) {
        let slot = Slot::from_reference(&rules, reference);
        let current = slot
            .stored(tx, owner)
            .await?
            .ok_or(ReviewRuntimeError::FileNotAttached)?;
        if current.file_id != id || current.file != reference.file {
            return Err(ReviewRuntimeError::FileNotAttached);
        }
    }
    Ok(())
}

/// List every unnamed file of the settled case for removal.
pub(super) async fn release_unnamed_files(
    transaction: &Transaction<'_>,
    record: &ReviewRequestRecord,
    result: Option<&Value>,
) -> Result<(), ReviewRuntimeError> {
    let named = read_file_references(
        &record.policy.document.result_files(),
        result.unwrap_or(&Value::Null),
    )
    .map_err(corrupt_file_reference)?
    .into_iter()
    .map(|item| item.file.document_id)
    .collect::<Vec<_>>();
    release_files(
        transaction,
        "request_id=$1 AND NOT(document_id=ANY($2::uuid[]))",
        &[&record.request_id, &named],
    )
    .await
}

/// List every file of the results erased now for removal, in the transaction
/// that erases them.
pub(super) async fn release_expired_files(
    transaction: &Transaction<'_>,
    now: DateTime<Utc>,
    requests: &[Uuid],
) -> Result<(), ReviewRuntimeError> {
    release_files(
        transaction,
        "request_id IN (SELECT r.request_id FROM casework_review_requests r
                         WHERE r.request_id=ANY($2) AND r.result_available_until<=$1)",
        &[&now, &requests],
    )
    .await
}

/// Move the files `predicate` selects to the removal list. What is listed
/// names a document and nothing else.
async fn release_files(
    transaction: &Transaction<'_>,
    predicate: &'static str,
    parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<(), ReviewRuntimeError> {
    transaction
        .execute(
            &format!(
                "WITH released AS (
                     DELETE FROM casework_review_files WHERE {predicate} RETURNING document_id)
                 INSERT INTO casework_review_file_erasures(document_id)
                 SELECT document_id FROM released"
            ),
            parameters,
        )
        .await?;
    Ok(())
}

/// Whether a document is listed for removal. A case never names one that is.
async fn waits_for_removal(
    transaction: &Transaction<'_>,
    document_id: Uuid,
) -> Result<bool, ReviewRuntimeError> {
    Ok(transaction
        .query_opt(
            "SELECT 1 FROM casework_review_file_erasures WHERE document_id=$1",
            &[&document_id],
        )
        .await?
        .is_some())
}

/// Count what still needs the document store. The policy is read as it is
/// stored, so a case this release cannot run counts as well.
pub(crate) async fn files_in_use(
    transaction: &tokio_postgres::Transaction<'_>,
) -> Result<FilesInUse, StoreError> {
    let count = |value: i64| u64::try_from(value).map_err(|_| StoreError::Corrupt);
    let mut in_use = FilesInUse {
        open: 0,
        settled: 0,
        erasures: 0,
    };
    for row in transaction
        .query(
            "SELECT policy_snapshot,count(*) FROM casework_review_requests
              WHERE lifecycle='reviewing' GROUP BY 1",
            &[],
        )
        .await?
    {
        if PolicyDocument::new(row.get(0)).uses_files() {
            in_use.open += count(row.get(1))?;
        }
    }
    let present: bool = transaction
        .query_one(
            "SELECT to_regclass('casework_review_file_erasures') IS NOT NULL",
            &[],
        )
        .await?
        .get(0);
    if present {
        let row = transaction
            .query_one(
                "SELECT (SELECT count(DISTINCT f.request_id) FROM casework_review_files f
                          JOIN casework_review_requests r USING(request_id)
                          WHERE r.lifecycle<>'reviewing'),
                        (SELECT count(*) FROM casework_review_file_erasures)",
                &[],
            )
            .await?;
        in_use.settled = count(row.get(0))?;
        in_use.erasures = count(row.get(1))?;
    }
    Ok(in_use)
}

async fn stored_file(
    transaction: &Transaction<'_>,
    predicate: &'static str,
    args: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<Option<StoredFile>, ReviewRuntimeError> {
    let row = transaction
        .query_opt(
            &format!(
                "SELECT f.file_id,f.document_id,f.version_id,f.digest,f.media_type,f.length
                 FROM casework_review_files f WHERE {predicate}"
            ),
            args,
        )
        .await?;
    row.map(|row| {
        Ok(StoredFile {
            file_id: row.get(0),
            file: ReviewResultFile {
                document_id: row.get(1),
                version_id: row.get(2),
                digest: ContentDigest::parse(&row.get::<_, String>(3))
                    .map_err(|_| ReviewRuntimeError::Corrupt)?,
                media_type: row.get(4),
                byte_size: u64::try_from(row.get::<_, i64>(5))
                    .map_err(|_| ReviewRuntimeError::Corrupt)?,
            },
        })
    })
    .transpose()
}

/// How often the task took or gave up a file. It only grows while the task is
/// open. The history is indexed by request.
async fn file_changes(
    transaction: &Transaction<'_>,
    request_id: Uuid,
    task_id: Uuid,
) -> Result<i64, ReviewRuntimeError> {
    Ok(transaction
        .query_one(
            "SELECT count(*) FROM casework_review_history
              WHERE request_id=$1 AND task_id=$2
                AND kind IN('task-file-attached','task-file-removed')",
            &[&request_id, &task_id],
        )
        .await?
        .get(0))
}

async fn record_file_history(
    transaction: &Transaction<'_>,
    record: &ReviewRequestRecord,
    task_id: Uuid,
    actor: &ActorContext,
    kind: &'static str,
) -> Result<Uuid, ReviewRuntimeError> {
    let event_id = Uuid::new_v4();
    transaction
        .execute(
            "INSERT INTO casework_review_history(
                event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
             VALUES($1,$2,$3,$4,$5,'{}'::jsonb,$6)",
            &[
                &event_id,
                &record.request_id,
                &task_id,
                &kind,
                &actor_reference(&actor.principal),
                &Utc::now(),
            ],
        )
        .await?;
    Ok(event_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identifiers(secret: u8) -> AuditKeyHasher {
        registry_platform_audit::AuditProfile::production_from_secret_bytes(
            zeroize::Zeroizing::new(vec![secret; 32]),
        )
        .unwrap()
        .key_hasher()
    }

    fn person(issuer: &str, subject: &str) -> ActorContext {
        ActorContext {
            principal: IssuerPrincipal {
                issuer: issuer.to_owned(),
                subject: subject.to_owned(),
            },
            ..crate::audit::tests::actor()
        }
    }

    fn file(bytes: &[u8], media_type: &str) -> NewReviewFile {
        NewReviewFile {
            media_type: media_type.to_owned(),
            length: bytes.len() as u64,
            digest: ContentDigest::for_bytes(bytes),
        }
    }

    #[test]
    fn a_reservation_key_repeats_for_one_upload_and_for_no_other() {
        let task = Uuid::from_u128(1);
        let analyst = person("https://identity.example.test", "analyst");
        let report = file(b"report", "application/pdf");
        let key = |secret, actor: &ActorContext, task, changes, new: &NewReviewFile| {
            reservation_key(&identifiers(secret), actor, task, changes, new).unwrap()
        };
        let one = key(1, &analyst, task, 0, &report);
        assert_eq!(one, key(1, &analyst, task, 0, &report));

        let colleague = person("https://identity.example.test", "colleague");
        let namesake = person("https://other.example.test", "analyst");
        let keys = std::collections::BTreeSet::from([
            one,
            // Without the secret nobody can work out the key of a known file.
            key(2, &analyst, task, 0, &report),
            key(1, &colleague, task, 0, &report),
            key(1, &namesake, task, 0, &report),
            key(1, &analyst, Uuid::from_u128(2), 0, &report),
            key(1, &analyst, task, 1, &report),
            key(1, &analyst, task, 0, &file(b"rep0rt", "application/pdf")),
            key(1, &analyst, task, 0, &file(b"report", "image/png")),
        ]);
        assert_eq!(keys.len(), 8);
    }
}
