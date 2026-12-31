// SPDX-License-Identifier: Apache-2.0

//! Document grants: one named recipient, one exact version, and an expiry
//! frozen at issue. A grant is issued and revoked only by the document's
//! custodian, under a profile the policy lists as granting or as the
//! represented principal when the policy permits it. A reserving system
//! that is not the custodian never grants. A grant is never extended, and revocation is
//! final. There is no organizational recipient and no invitation.
//!
//! A grant is pushed, not evaluated: release checks that the grant exists,
//! is unrevoked and unexpired, names the caller, and names the exact
//! version, and that the caller's profile is one of the policy's recipient
//! profiles. No live predicate is consulted. A grant may also name the issuer
//! its recipient signs in with. Only a verified call context proves that one,
//! so such a grant stays closed for a caller that presents none.

use chrono::{DateTime, Utc};
use registry_documents_core::{
    grant_expiry_hours, place_grant, ActorKind, Caller, DocumentGrantPage, DocumentGrantView,
    GrantState, GranteeRef, IssueGrantRequest, ProblemCode, Receipt, Settlement,
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_yaml::ExternalId;
use serde_json::{json, Value};
use tokio_postgres::Row;
use uuid::Uuid;

use super::{
    checked, key_digest, next_cursor, record_key, replay, request_digest, timestamp, unavailable,
    Cursor, DocumentService, PageRequest, Record, Replay, ServiceError, Spending,
};
use crate::audit::{GRANT_ISSUE_EVENT, GRANT_REVOKE_EVENT};
use crate::hooks::{DocumentEvent, GrantChange};

/// The columns [`Grant::from_row`] reads, by name.
const GRANT_COLUMNS: &str = "grant_record.grant_id, grant_record.document_id,
    grant_record.version_id, grant_record.grantee_issuer, grant_record.grantee_subject,
    grant_record.grantee_kind,
    grant_record.grantee_sign_in_issuer,
    grant_record.issued_at,
    grant_record.expires_at, grant_record.revoked_at,
    grant_record.expires_at <= now() AS lapsed";

/// One stored grant.
struct Grant {
    id: Uuid,
    document_id: Uuid,
    version_id: Uuid,
    grantee_issuer: String,
    grantee: String,
    grantee_kind: ActorKind,
    grantee_sign_in_issuer: Option<String>,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    lapsed: bool,
}

impl Grant {
    fn from_row(row: &Row) -> Result<Self, String> {
        fn get<'a, T: tokio_postgres::types::FromSql<'a>>(
            row: &'a Row,
            name: &str,
        ) -> Result<T, String> {
            row.try_get(name).map_err(|error| error.to_string())
        }
        Ok(Self {
            id: get(row, "grant_id")?,
            document_id: get(row, "document_id")?,
            version_id: get(row, "version_id")?,
            grantee_issuer: get(row, "grantee_issuer")?,
            grantee: get(row, "grantee_subject")?,
            grantee_kind: ActorKind::from_str_exact(&get::<String>(row, "grantee_kind")?)
                .ok_or("an unknown grantee kind")?,
            grantee_sign_in_issuer: get(row, "grantee_sign_in_issuer")?,
            issued_at: get(row, "issued_at")?,
            expires_at: get(row, "expires_at")?,
            revoked_at: get(row, "revoked_at")?,
            lapsed: get(row, "lapsed")?,
        })
    }

    fn cursor(&self) -> Cursor {
        Cursor {
            at: self.issued_at,
            id: self.id,
        }
    }

    fn view(&self) -> Result<DocumentGrantView, String> {
        let state = match (self.revoked_at, self.lapsed) {
            (Some(_), _) => GrantState::Revoked,
            (None, true) => GrantState::Expired,
            (None, false) => GrantState::Active,
        };
        Ok(DocumentGrantView {
            id: self.id.to_string(),
            document_id: self.document_id.to_string(),
            version_id: self.version_id.to_string(),
            grantee: GranteeRef {
                issuer: Some(
                    ExternalId::new(self.grantee_issuer.clone())
                        .map_err(|error| error.to_string())?,
                ),
                subject: ExternalId::new(self.grantee.clone())
                    .map_err(|error| error.to_string())?,
                kind: self.grantee_kind,
                sign_in_issuer: self
                    .grantee_sign_in_issuer
                    .clone()
                    .map(ExternalId::new)
                    .transpose()
                    .map_err(|error| error.to_string())?,
            },
            state,
            issued_at: timestamp(self.issued_at),
            expires_at: timestamp(self.expires_at),
            revoked_at: self.revoked_at.map(timestamp),
        })
    }
}

fn decode_grants(rows: &[Row]) -> Result<Vec<Grant>, ServiceError> {
    rows.iter()
        .map(Grant::from_row)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| unavailable("grant decode", &error))
}

fn grant_views(grants: &[Grant], limit: u32) -> Result<Vec<DocumentGrantView>, ServiceError> {
    grants
        .iter()
        .take(limit as usize)
        .map(Grant::view)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| unavailable("grant decode", &error))
}

/// The idempotency operation a grant issue on `document_id` is keyed under.
fn issue_operation(document_id: Uuid) -> String {
    format!("document.grant:{document_id}")
}

impl DocumentService {
    /// The document `caller` may manage (or, when not `managing`, list) the
    /// grants of, which only the custodian may. A caller that may not see
    /// the document is answered as if it did not exist; one that
    /// sees it without grant authority is `profile.not-authorized`.
    async fn grantable_in<C: tokio_postgres::GenericClient>(
        &self,
        client: &C,
        caller: &Caller,
        document_id: Uuid,
        managing: bool,
    ) -> Result<Record, ServiceError> {
        let record = Self::record_in(client, document_id)
            .await?
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?;
        let access = self.access_in(client, caller, &record).await?;
        if !access.sees() {
            return Err(ServiceError::concealed(FailedCheck::Visibility));
        }
        let allowed = if managing {
            access.standing.may_grant
        } else {
            access.standing.may_list_grants()
        };
        if !allowed {
            // A caller that sees the document and does not hold custody of it
            // is refused because the document belongs to another caller. A
            // custodian is refused because its profile has no grant authority.
            let check = if access.standing.custodian {
                FailedCheck::Operation
            } else {
                FailedCheck::Ownership
            };
            return Err(ServiceError::not_authorized(check));
        }
        Ok(record)
    }

    /// Issue one grant on the exact version `request` names, under the
    /// idempotency key `key`. The expiry is fixed now: the policy default,
    /// or the asked hours up to the policy maximum. A repeated key re-runs
    /// authorization and answers with the grant as it stands.
    pub async fn issue_grant(
        &self,
        caller: &Caller,
        key: &str,
        document_id: Uuid,
        request: &IssueGrantRequest,
    ) -> Result<DocumentGrantView, ServiceError> {
        match self
            .issuance(caller, key, document_id, request, false)
            .await?
        {
            Receipt::Found(view) => Ok(view),
            Receipt::Absent => Err(unavailable("grant", &"missing creation result")),
        }
    }

    /// Observe an exact grant creation without issuing or extending it.
    pub async fn grant_receipt(
        &self,
        caller: &Caller,
        key: &str,
        document_id: Uuid,
        request: &IssueGrantRequest,
    ) -> Result<Receipt<DocumentGrantView>, ServiceError> {
        self.issuance(caller, key, document_id, request, true).await
    }

    /// Close `key` so that it never issues a grant on `document_id`, or
    /// answer with the grant it already issued. Closing does not revoke.
    pub async fn settle_grant(
        &self,
        caller: &Caller,
        key: &str,
        document_id: Uuid,
        request: &IssueGrantRequest,
    ) -> Result<Settlement<DocumentGrantView>, ServiceError> {
        let audit = self
            .begin(
                GRANT_ISSUE_EVENT,
                json!({
                    "event": GRANT_ISSUE_EVENT,
                    "settlement": true,
                    "actor": self.actor_reference(caller)?,
                    "profile": caller.profile_id,
                    "documentId": document_id.to_string(),
                    "versionId": checked(Uuid::parse_str(&request.version_id).ok()),
                }),
            )
            .await?;
        let result = async {
            let key = key_digest(caller, &issue_operation(document_id), key);
            let Some(grant_id) = self
                .close_key(caller, &key, &request_digest(request)?)
                .await?
            else {
                return Ok(Settlement::Closed);
            };
            let client = self.client().await?;
            Self::recorded_grant_in(&**client, grant_id, document_id)
                .await
                .map(Settlement::Found)
        }
        .await;
        let success = match &result {
            Ok(Settlement::Found(view)) => json!({
                "event": GRANT_ISSUE_EVENT,
                "outcome": "receipt-found",
                "grantId": view.id,
                "expiresAt": view.expires_at,
            }),
            _ => json!({"event": GRANT_ISSUE_EVENT, "outcome": "key-closed"}),
        };
        Self::finish(audit, GRANT_ISSUE_EVENT, &result, success).await?;
        result
    }

    async fn issuance(
        &self,
        caller: &Caller,
        key: &str,
        document_id: Uuid,
        request: &IssueGrantRequest,
        lookup_only: bool,
    ) -> Result<Receipt<DocumentGrantView>, ServiceError> {
        let reference = self.actor_reference(caller)?;
        let version_id = Uuid::parse_str(&request.version_id).ok();
        let audit = self
            .begin(
                GRANT_ISSUE_EVENT,
                json!({
                    "event": GRANT_ISSUE_EVENT,
                    "lookupOnly": lookup_only,
                    "actor": reference,
                    "profile": caller.profile_id,
                    "documentId": document_id.to_string(),
                    "versionId": checked(version_id),
                }),
            )
            .await?;
        let result = self
            .issue_inner(caller, key, document_id, version_id, request, lookup_only)
            .await;
        let success = match &result {
            Ok(Receipt::Absent) => json!({"event":GRANT_ISSUE_EVENT,"outcome":"receipt-absent"}),
            Ok(Receipt::Found(view)) => json!({
                "event": GRANT_ISSUE_EVENT,
                "outcome": if lookup_only { "receipt-found" } else { "issued" },
                "grantId": view.id,
                "expiresAt": view.expires_at,
            }),
            Err(_) => Value::Null,
        };
        Self::finish(audit, GRANT_ISSUE_EVENT, &result, success).await?;
        result
    }

    async fn issue_inner(
        &self,
        caller: &Caller,
        key: &str,
        document_id: Uuid,
        version_id: Option<Uuid>,
        request: &IssueGrantRequest,
        lookup_only: bool,
    ) -> Result<Receipt<DocumentGrantView>, ServiceError> {
        let mut client = self.client().await?;
        let record = self
            .grantable_in(&**client, caller, document_id, true)
            .await?;
        let version_id = version_id
            .filter(|id| *id == record.version_id)
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?;
        if record
            .releasable_digest(&self.settings.verifier_binding)
            .is_none()
        {
            return Err(ProblemCode::DocumentVersionNotReleasable.into());
        }
        let policy = self
            .policy(&record.policy_id)
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?;
        let hours = i32::try_from(grant_expiry_hours(policy, request.expiry_hours)?)
            .map_err(|_| ProblemCode::RequestUnprocessable)?;
        let days = i32::try_from(self.settings.idempotency_days)
            .map_err(|error| unavailable("idempotency retention", &error))?;
        let key = key_digest(caller, &issue_operation(document_id), key);
        let digest = request_digest(request)?;
        let issuer = request
            .grantee
            .issuer
            .as_ref()
            .map_or(caller.issuer.as_str(), ExternalId::as_str);
        let transaction = client
            .transaction()
            .await
            .map_err(|error| unavailable("grant transaction", &error))?;
        self.store
            .fence(&transaction)
            .await
            .map_err(|error| unavailable("grant package admission", &error))?;
        let grant_id = match replay(&transaction, &key, &digest).await? {
            Replay::Repeat(grant_id) => grant_id,
            Replay::Fresh if lookup_only => return Ok(Receipt::Absent),
            Replay::Fresh => {
                if !self.settings.recipient_issuers.contains(issuer) {
                    return Err(ProblemCode::DocumentGrantIssuerUnknown.into());
                }
                Self::refuse_erasing(&transaction, version_id).await?;
                // Only for a new grant: a repeat answers the recorded one.
                let sign_in_issuer = place_grant(
                    issuer,
                    request.grantee.kind,
                    request
                        .grantee
                        .sign_in_issuer
                        .as_ref()
                        .map(ExternalId::as_str),
                    self.settings.verifies_call_contexts,
                )?;
                let grant_id = Uuid::new_v4();
                transaction
                    .execute(
                        "INSERT INTO documents_grants
                             (grant_id, document_id, version_id, grantee_issuer, grantee_subject,
                              grantee_kind, granted_by_issuer, granted_by_subject,
                              granted_by_profile, issued_at, expires_at,
                              grantee_sign_in_issuer)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, transaction_timestamp(),
                                 transaction_timestamp() + make_interval(hours => $10), $11)",
                        &[
                            &grant_id,
                            &document_id,
                            &version_id,
                            &issuer,
                            &request.grantee.subject.as_str(),
                            &request.grantee.kind.as_str(),
                            &caller.issuer,
                            &caller.subject,
                            &caller.profile_id.as_str(),
                            &hours,
                            &sign_in_issuer,
                        ],
                    )
                    .await
                    .map_err(|error| unavailable("grant insert", &error))?;
                record_key(
                    &transaction,
                    &key,
                    &digest,
                    Spending::Created(grant_id),
                    days,
                )
                .await?;
                self.capture_grant_event(&transaction, caller, grant_id, GrantChange::Issued)
                    .await?;
                grant_id
            }
        };
        let view = Self::recorded_grant_in(&*transaction, grant_id, document_id).await?;
        transaction
            .commit()
            .await
            .map_err(|error| unavailable("grant commit", &error))?;
        Ok(Receipt::Found(view))
    }

    /// The grant an idempotency key recorded, as it stands.
    async fn recorded_grant_in<C: tokio_postgres::GenericClient>(
        client: &C,
        grant_id: Uuid,
        document_id: Uuid,
    ) -> Result<DocumentGrantView, ServiceError> {
        let row = client
            .query_opt(
                &format!(
                    "SELECT {GRANT_COLUMNS} FROM documents_grants AS grant_record
                      WHERE grant_record.grant_id = $1 AND grant_record.document_id = $2"
                ),
                &[&grant_id, &document_id],
            )
            .await
            .map_err(|error| unavailable("grant read", &error))?
            .ok_or_else(|| unavailable("grant read", &"the recorded grant is missing"))?;
        Grant::from_row(&row)
            .and_then(|grant| grant.view())
            .map_err(|error| unavailable("grant decode", &error))
    }

    /// Revoke one grant. Revocation is final and repeating it changes
    /// nothing; a release already admitted completes within its deadline.
    pub async fn revoke_grant(
        &self,
        caller: &Caller,
        grant_id: Uuid,
    ) -> Result<DocumentGrantView, ServiceError> {
        let reference = self.actor_reference(caller)?;
        let audit = self
            .begin(
                GRANT_REVOKE_EVENT,
                json!({
                    "event": GRANT_REVOKE_EVENT,
                    "actor": reference,
                    "profile": caller.profile_id,
                    "grantId": grant_id.to_string(),
                }),
            )
            .await?;
        let result = self.revoke_inner(caller, grant_id).await;
        let success = match &result {
            Ok(view) => json!({
                "event": GRANT_REVOKE_EVENT,
                "outcome": "revoked",
                "revokedAt": view.revoked_at,
            }),
            Err(_) => Value::Null,
        };
        Self::finish(audit, GRANT_REVOKE_EVENT, &result, success).await?;
        result
    }

    async fn revoke_inner(
        &self,
        caller: &Caller,
        grant_id: Uuid,
    ) -> Result<DocumentGrantView, ServiceError> {
        let mut client = self.client().await?;
        let document_id: Uuid = client
            .query_opt(
                "SELECT document_id FROM documents_grants WHERE grant_id = $1",
                &[&grant_id],
            )
            .await
            .map_err(|error| unavailable("grant read", &error))?
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?
            .try_get(0)
            .map_err(|error| unavailable("grant decode", &error))?;
        self.grantable_in(&**client, caller, document_id, true)
            .await?;
        let transaction = client
            .transaction()
            .await
            .map_err(|error| unavailable("grant transaction", &error))?;
        self.store
            .fence(&transaction)
            .await
            .map_err(|error| unavailable("grant package admission", &error))?;
        let already_revoked = transaction
            .query_one(
                "SELECT revoked_at IS NOT NULL FROM documents_grants
                  WHERE grant_id = $1 FOR UPDATE",
                &[&grant_id],
            )
            .await
            .map_err(|error| unavailable("grant read", &error))?
            .try_get::<_, bool>(0)
            .map_err(|error| unavailable("grant decode", &error))?;
        let row = transaction
            .query_one(
                &format!(
                    "UPDATE documents_grants AS grant_record
                        SET revoked_at = COALESCE(grant_record.revoked_at, now()),
                            revision = grant_record.revision
                                + CASE WHEN grant_record.revoked_at IS NULL THEN 1 ELSE 0 END
                      WHERE grant_record.grant_id = $1
                  RETURNING {GRANT_COLUMNS}"
                ),
                &[&grant_id],
            )
            .await
            .map_err(|error| unavailable("grant revoke", &error))?;
        // Repeating a revocation changes nothing, so it reports nothing.
        if !already_revoked {
            self.capture_grant_event(&transaction, caller, grant_id, GrantChange::Revoked)
                .await?;
        }
        transaction
            .commit()
            .await
            .map_err(|error| unavailable("grant commit", &error))?;
        Grant::from_row(&row)
            .and_then(|grant| grant.view())
            .map_err(|error| unavailable("grant decode", &error))
    }

    /// Capture a `document-grant.changed` event inside the transaction that
    /// issues or revokes the grant. A capture that fails refuses the change
    /// with it; a delivery that later fails never reaches it.
    pub(crate) async fn capture_grant_event(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        caller: &Caller,
        grant_id: Uuid,
        change: GrantChange,
    ) -> Result<(), ServiceError> {
        let event = DocumentEvent::grant(transaction, grant_id, change, caller.kind)
            .await
            .map_err(|error| unavailable("grant event read", &error))?;
        self.hooks
            .capture(transaction, &event)
            .await
            .map_err(|error| unavailable("grant event capture", &error))?;
        Ok(())
    }

    /// Every grant on one document, in every state, oldest first.
    pub async fn document_grants(
        &self,
        caller: &Caller,
        document_id: Uuid,
        page: &PageRequest,
    ) -> Result<DocumentGrantPage, ServiceError> {
        let client = self.client().await?;
        self.grantable_in(&**client, caller, document_id, false)
            .await?;
        let fetch = page.fetch();
        let rows = match page.cursor {
            Some(cursor) => client
                .query(
                    &format!(
                        "SELECT {GRANT_COLUMNS} FROM documents_grants AS grant_record
                          WHERE grant_record.document_id = $1
                            AND (grant_record.issued_at, grant_record.grant_id) > ($2, $3)
                          ORDER BY grant_record.issued_at, grant_record.grant_id
                          LIMIT $4"
                    ),
                    &[&document_id, &cursor.at, &cursor.id, &fetch],
                )
                .await
                .map_err(|error| unavailable("grant list", &error))?,
            None => client
                .query(
                    &format!(
                        "SELECT {GRANT_COLUMNS} FROM documents_grants AS grant_record
                          WHERE grant_record.document_id = $1
                          ORDER BY grant_record.issued_at, grant_record.grant_id
                          LIMIT $2"
                    ),
                    &[&document_id, &fetch],
                )
                .await
                .map_err(|error| unavailable("grant list", &error))?,
        };
        drop(client);
        let grants = decode_grants(&rows)?;
        Ok(DocumentGrantPage {
            next_cursor: next_cursor(&grants, page.limit, Grant::cursor),
            items: grant_views(&grants, page.limit)?,
        })
    }

    /// The active grants that name `caller`, on a version releasable now
    /// under a policy that admits `caller`'s profile as a recipient, oldest
    /// first. Every condition is in the query, before its limit, so a page
    /// is short only at the end of the list.
    pub async fn received_grants(
        &self,
        caller: &Caller,
        page: &PageRequest,
    ) -> Result<DocumentGrantPage, ServiceError> {
        let policies: Vec<&str> = self
            .project
            .document_policies
            .iter()
            .filter(|(_, policy)| policy.recipient_profiles.contains(&caller.profile_id))
            .map(|(id, _)| id.as_str())
            .collect();
        let kind = caller.kind.as_str();
        let sign_in_issuer = caller.sign_in_issuer();
        let without_sign_in_issuer = caller.opens_grant_without_sign_in_issuer();
        let fetch = page.fetch();
        let client = self.client().await?;
        let rows = match page.cursor {
            Some(cursor) => client
                .query(
                    &format!(
                        "SELECT {GRANT_COLUMNS}
                           FROM documents_grants AS grant_record
                           JOIN documents_documents AS document
                             ON document.document_id = grant_record.document_id
                           JOIN documents_versions AS version
                             ON version.version_id = grant_record.version_id
                          WHERE grant_record.grantee_issuer = $1
                            AND grant_record.grantee_subject = $2
                            AND grant_record.grantee_kind = $3
                            AND grant_record.revoked_at IS NULL
                            AND grant_record.expires_at > now()
                            AND document.policy_id = ANY($4)
                            AND version.eligibility = 'releasable'
                            AND version.verified_binding_digest = $5
                            AND (grant_record.grantee_sign_in_issuer = $6
                                 OR (grant_record.grantee_sign_in_issuer IS NULL AND $7))
                            AND (grant_record.issued_at, grant_record.grant_id) > ($8, $9)
                          ORDER BY grant_record.issued_at, grant_record.grant_id
                          LIMIT $10"
                    ),
                    &[
                        &caller.issuer,
                        &caller.subject,
                        &kind,
                        &policies,
                        &self.settings.verifier_binding,
                        &sign_in_issuer,
                        &without_sign_in_issuer,
                        &cursor.at,
                        &cursor.id,
                        &fetch,
                    ],
                )
                .await
                .map_err(|error| unavailable("grant list", &error))?,
            None => client
                .query(
                    &format!(
                        "SELECT {GRANT_COLUMNS}
                           FROM documents_grants AS grant_record
                           JOIN documents_documents AS document
                             ON document.document_id = grant_record.document_id
                           JOIN documents_versions AS version
                             ON version.version_id = grant_record.version_id
                          WHERE grant_record.grantee_issuer = $1
                            AND grant_record.grantee_subject = $2
                            AND grant_record.grantee_kind = $3
                            AND grant_record.revoked_at IS NULL
                            AND grant_record.expires_at > now()
                            AND document.policy_id = ANY($4)
                            AND version.eligibility = 'releasable'
                            AND version.verified_binding_digest = $5
                            AND (grant_record.grantee_sign_in_issuer = $6
                                 OR (grant_record.grantee_sign_in_issuer IS NULL AND $7))
                          ORDER BY grant_record.issued_at, grant_record.grant_id
                          LIMIT $8"
                    ),
                    &[
                        &caller.issuer,
                        &caller.subject,
                        &kind,
                        &policies,
                        &self.settings.verifier_binding,
                        &sign_in_issuer,
                        &without_sign_in_issuer,
                        &fetch,
                    ],
                )
                .await
                .map_err(|error| unavailable("grant list", &error))?,
        };
        drop(client);
        let grants = decode_grants(&rows)?;
        Ok(DocumentGrantPage {
            next_cursor: next_cursor(&grants, page.limit, Grant::cursor),
            items: grant_views(&grants, page.limit)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_issue_key_is_scoped_to_its_document() {
        assert_ne!(issue_operation(Uuid::nil()), issue_operation(Uuid::max()));
    }
}
