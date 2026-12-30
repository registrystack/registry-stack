// SPDX-License-Identifier: Apache-2.0

//! Native storage only. All calls require an existing, authorized Action
//! transaction at READ COMMITTED. Nothing in this file admits an operation.

use super::*;
use crate::idempotency::StoredMutationResult;

// The native key may be spent without an application. Absence, an expired
// receipt, and an application with no disclosed results are not prevention.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum NativeKey {
    Vacant,
    Prevented,
    Applied(Uuid),
}

impl NativeKey {
    fn read(held: Option<&StoredMutationResult>, application: Option<Uuid>) -> Result<Self> {
        match (held, application) {
            (None, None) => Ok(Self::Vacant),
            (Some(row), None)
                if row.metadata == (StoredResultMetadata::ImmediateAction { result_count: 0 })
                    && row.response == prevented_action_response()? =>
            {
                Ok(Self::Prevented)
            }
            (Some(row), Some(id))
                if !id.is_nil()
                    && row.response.status() == 200
                    && matches!(row.metadata, StoredResultMetadata::ImmediateAction { .. }) =>
            {
                let body: Value = serde_json::from_slice(row.response.body())
                    .map_err(|_may_quote_held_receipt| MutationError::Unavailable)?;
                if body.get("settlement").is_some() || body["applicationId"] != id.to_string() {
                    return Err(MutationError::Unavailable);
                }
                // Full link and current disclosure checks still precede release.
                Ok(Self::Applied(id))
            }
            _ => Err(MutationError::Unavailable),
        }
    }

    pub(super) fn check(&self, history: &History) -> Result<()> {
        let expected = match history {
            History::Missing | History::Prepared => Self::Vacant,
            History::Terminal { fact, .. } => {
                fact.application.map_or(Self::Prevented, Self::Applied)
            }
        };
        if self != &expected {
            return Err(MutationError::Unavailable);
        }
        Ok(())
    }
}

// Only the existing authorized SettleReceipt call can supply this evidence.
// No authority or independent native mutation is created here.
pub(in crate::mutation::action) struct Settlement<'a> {
    pub binding: &'a ResolvedIdempotencyBinding,
    pub operation: &'a str,
    pub correlation: &'a RequestCorrelation,
    pub entry: &'a AuditEntry,
}

impl Settlement<'_> {
    pub(super) fn check(&self) -> Result<()> {
        let record = self.entry.record();
        if self.operation.is_empty()
            || self.entry.correlation() != self.correlation.request_id().to_string()
            || record["traceId"] != self.correlation.trace_id().as_str()
            || record["operationId"] != self.operation
            || record["principalReference"] != self.binding.principal_reference
        {
            return Err(MutationError::Unavailable);
        }
        Ok(())
    }
}

pub(in crate::mutation::action) struct Locked<'a, 'db> {
    guarded: &'a mut GuardedTransaction<'db>,
    attempt: &'a Attempt,
    history: History,
}

// Supplied by the existing, authorized native decision after each wait.
// The caller must not produce this while ordered withdrawal checks are unavailable.
pub(in crate::mutation::action) struct Current<'a> {
    pub claims: &'a ActionClaimContext,
    pub native: &'a ResolvedIdempotencyBinding,
    pub upper: i64,
    pub limit: i64,
}

impl Attempt {
    // Only a successful commit of this dedicated preparation transaction
    // can produce Prepared. A later lookup of an open start is Pending.
    pub(in crate::mutation::action) async fn prepare<'a>(
        &self,
        mut guarded: GuardedTransaction<'_>,
        presented: &Match,
        binding: &ResolvedIdempotencyBinding,
        check: impl Fn() -> Result<Current<'a>>,
    ) -> Result<Observation> {
        let locked = self.lock(&mut guarded, presented, binding).await?;
        if matches!(locked.history, History::Terminal { .. }) {
            // A linked answer additionally needs the authorized native replay.
            return locked.resolve(None).await;
        }
        locked.stage_preparation(&check).await?;
        guarded
            .commit()
            .await
            .map_err(|_may_quote_database_detail| MutationError::CommitUnresolved)?;
        self.check_current(&check()?)?;
        Ok(self.observe(Resolution::Prepared))
    }

    pub(super) fn check_current(&self, now: &Current<'_>) -> Result<()> {
        check_current_action_grant(now.claims)?;
        self.check_binding(now.native)?;
        if now.native.caller.subject != now.claims.principal()
            || now.claims.action_id() != self.action
            || now.claims.acting_for() != self.party
            || !self.plan.covered_by(now.claims)
        {
            return Err(MutationError::PreconditionFailed);
        }
        self.current(now.upper, now.limit)
    }

    pub(super) fn check_binding(&self, binding: &ResolvedIdempotencyBinding) -> Result<()> {
        if binding.caller.scope != "mutation"
            || self.original["nativeKey"] != binding.key_reference
            || self.native_binding != binding.binding_reference
        {
            return Err(MutationError::PreconditionFailed);
        }
        Ok(())
    }

    pub(in crate::mutation::action) async fn lock<'a, 'db>(
        &'a self,
        guarded: &'a mut GuardedTransaction<'db>,
        presented: &Match,
        binding: &ResolvedIdempotencyBinding,
    ) -> Result<Locked<'a, 'db>> {
        let (locked, key) = self.load(guarded, presented, binding).await?;
        key.check(&locked.history)?;
        Ok(locked)
    }

    // On restart, take the obligation only from the original guarded owner
    // read. Release the transaction before any journal read or writer check.
    pub(in crate::mutation::action) async fn recover_publication(
        &self,
        mut guarded: GuardedTransaction<'_>,
        presented: &Match,
        binding: &ResolvedIdempotencyBinding,
        audit: &RegistryAudit,
        posture: registry_platform_config::Posture,
    ) -> Result<Option<recovery::Accepted>> {
        let history = self.lock(&mut guarded, presented, binding).await?.history;
        guarded
            .rollback()
            .await
            .map_err(|_may_quote_database_detail| MutationError::Unavailable)?;
        match history {
            History::Terminal {
                published: true, ..
            } => Ok(None),
            History::Terminal {
                fact,
                published: false,
            } => recovery::accepted(self, fact, audit, posture)
                .await
                .map(Some),
            _ => Err(MutationError::Unavailable),
        }
    }

    // After native settlement and before commit in that same transaction.
    // A duplicate or loser must resolve the original, never append again.
    pub(in crate::mutation::action) async fn record_stop(
        &self,
        guarded: &mut GuardedTransaction<'_>,
        presented: &Match,
        reason: Reason,
        settlement: Settlement<'_>,
    ) -> Result<()> {
        let (locked, key) = self.load(guarded, presented, settlement.binding).await?;
        if matches!(locked.history, History::Terminal { .. }) {
            return Err(MutationError::Conflict);
        }
        if key != NativeKey::Prevented {
            return Err(MutationError::Unavailable);
        }
        settlement.check()?;
        let fact = self.stop_fact(reason, settlement.entry)?;
        if matches!(locked.history, History::Missing) {
            locked.insert(&self.start(true)).await?;
        }
        locked.insert(&fact).await
    }

    // Take the ordinary Action key first, then the original attempt and
    // finally the local slot. Never reinterpret a mismatched or expired key.
    async fn load<'a, 'db>(
        &'a self,
        guarded: &'a mut GuardedTransaction<'db>,
        presented: &Match,
        binding: &ResolvedIdempotencyBinding,
    ) -> Result<(Locked<'a, 'db>, NativeKey)> {
        if presented != &self.matched {
            return Err(MutationError::Conflict);
        }
        self.check_binding(binding)?;
        let tx = guarded.transaction();
        let held = lock_and_load(tx, binding).await?;
        for key in [&self.root, &self.slot] {
            tx.execute(LOCK, &[key]).await.map_err(map_database_error)?;
        }
        let rows = tx
            .query(LOAD, &[&self.root])
            .await
            .map_err(map_database_error)?;
        let facts = rows
            .iter()
            .map(|row| Fact {
                key: row.get(0),
                binding: row.get(1),
                data: row.get(2),
                application: row.get(3),
            })
            .collect::<Vec<_>>();
        let history = self.restore(&facts)?;
        let stored = tx
            .query_opt(APPLICATION_ID, &[&binding.key_reference])
            .await
            .map_err(map_database_error)?;
        if held.is_some() != stored.is_some() {
            return Err(MutationError::Unavailable);
        }
        let application = stored.and_then(|row| row.get::<_, Option<Uuid>>(0));
        let key = NativeKey::read(held.as_ref(), application)?;
        Ok((
            Locked {
                guarded,
                attempt: self,
                history,
            },
            key,
        ))
    }
}

impl<'db> Locked<'_, 'db> {
    // The caller has already authorized disclosure. Require the native
    // recovery path (with its current row checks) for every linked read.
    pub(in crate::mutation::action) async fn resolve(
        &self,
        replay: Option<&MutationOutcome>,
    ) -> Result<Observation> {
        if let History::Terminal {
            fact,
            published: true,
        } = &self.history
        {
            if fact.application.is_some() {
                let Some(outcome) = replay.filter(|answer| answer.replayed()) else {
                    return Ok(self.attempt.observe(Resolution::Unknown));
                };
                let native = self.native(outcome.response()).await?;
                return Ok(self.attempt.observe(self.history.visible(Some(&native))?));
            }
        }
        Ok(self.attempt.observe(self.history.visible(None)?))
    }

    async fn insert(&self, fact: &Fact) -> Result<()> {
        let changed = self
            .guarded
            .transaction()
            .execute(
                APPEND,
                &[&fact.key, &fact.binding, &fact.data, &fact.application],
            )
            .await
            .map_err(map_database_error)?;
        if changed != 1 {
            return Err(MutationError::Unavailable);
        }
        Ok(())
    }

    // Only a stopped, exactly published predecessor frees the slot.
    // Keep all old starts to prevent reuse of a selection or generation.
    async fn check_slot(&self) -> Result<()> {
        let busy: bool = self
            .guarded
            .transaction()
            .query_one(BUSY, &[&self.attempt.slot, &self.attempt.root])
            .await
            .map_err(map_database_error)?
            .get(0);
        if busy {
            return Err(MutationError::Conflict);
        }
        Ok(())
    }

    // The decision callback is local and synchronous. Recheck the exact
    // principal, native conditions, current limits and ordered vetoes after
    // waits. An error requires rollback, including after an insert.
    fn fresh<'a>(&self, check: &impl Fn() -> Result<Current<'a>>) -> Result<()> {
        let now = check()?;
        self.attempt.check_current(&now)
    }

    async fn stage_preparation<'a>(self, check: impl Fn() -> Result<Current<'a>>) -> Result<()> {
        if matches!(self.history, History::Terminal { .. }) {
            return Err(MutationError::Conflict);
        }
        self.check_slot().await?;
        self.fresh(&check)?;
        if !self.history.pending() {
            self.insert(&self.attempt.start(false)).await?;
            self.fresh(&check)?;
        }
        Ok(())
    }

    // Call before the native changes. A dispatch, a deadline alone or a
    // preparation is never proof of a current authenticated reservation.
    pub(in crate::mutation::action) async fn require_prepared<'a>(
        &mut self,
        check: impl Fn() -> Result<Current<'a>>,
    ) -> Result<&mut GuardedTransaction<'db>> {
        if !self.history.pending() {
            return Err(MutationError::Conflict);
        }
        self.check_slot().await?;
        self.fresh(&check)?;
        Ok(self.guarded)
    }

    // In the SAME transaction, after insert_action_result_links and before
    // commit_and_answer. Never invoke the Action from this store.
    pub(in crate::mutation::action) async fn record_link<'a>(
        mut self,
        held: &HeldResponse,
        written: &BTreeMap<(String, Uuid), CurrentRow>,
        entry: &AuditEntry,
        profile: &AuditProfile,
        check: impl Fn() -> Result<Current<'a>>,
    ) -> Result<()> {
        self.require_prepared(&check).await?;
        let native = self.native(held).await?;
        self.attempt.check_posting(&native, written)?;
        self.fresh(&check)?;
        let fact = self
            .attempt
            .link_fact(&native, Uuid::new_v4(), entry, profile)?;
        self.insert(&fact).await?;
        self.fresh(&check)
    }

    // In a NEW transaction, only after the exact native response entry
    // was accepted. Never perform an audit append under an owner lock.
    pub(in crate::mutation::action) async fn record_publication(
        self,
        accepted: &recovery::Accepted,
    ) -> Result<()> {
        let History::Terminal { fact, published } = &self.history else {
            return Err(MutationError::Unavailable);
        };
        let marker = accepted.marker(fact)?;
        if !published {
            self.insert(marker).await?;
        }
        Ok(())
    }

    async fn native(&self, held: &HeldResponse) -> Result<Native> {
        let a = self.attempt;
        let key = a.original["nativeKey"]
            .as_str()
            .ok_or(MutationError::Unavailable)?;
        let rows = self
            .guarded
            .transaction()
            .query(
                APPLICATION,
                &[
                    &key,
                    &a.native_binding,
                    &a.action,
                    &held.body(),
                    &a.activation,
                ],
            )
            .await
            .map_err(map_database_error)?;
        let app = rows.first().ok_or(MutationError::Unavailable)?;
        let count =
            usize::try_from(app.get::<_, i16>(1)).map_err(|_| MutationError::Unavailable)?;
        if count != rows.len() {
            return Err(MutationError::Unavailable);
        }
        let mut results = Map::new();
        for row in &rows {
            let name = row.get::<_, String>(2);
            let kind = if name == a.plan.link {
                "create"
            } else {
                "patch"
            };
            if row.get::<_, &str>(6) != kind || row.get::<_, &str>(7) != a.action {
                return Err(MutationError::Unavailable);
            }
            let record = row.get::<_, Uuid>(4);
            results.insert(
                name,
                action_result_json(row.get(3), &record.to_string(), row.get(5)),
            );
        }
        a.check_native(app.get(0), &results, held)
    }
}

// The integration test supplies a decision at each owner boundary. No
// runtime caller or authority is inferred from a marker or a deadline.
#[cfg(feature = "postgres-test")]
pub(in crate::mutation::action) struct Posting<'a> {
    pub attempt: &'a Attempt,
    pub presented: &'a Match,
    pub current: &'a (dyn Fn(&Match) -> Result<(i64, i64)> + Sync),
}

#[cfg(feature = "postgres-test")]
impl Posting<'_> {
    fn decision<'a>(
        &self,
        claims: &'a ActionClaimContext,
        binding: &'a ResolvedIdempotencyBinding,
    ) -> Result<Current<'a>> {
        let (upper, limit) = (self.current)(self.presented)?;
        Ok(Current {
            claims,
            native: binding,
            upper,
            limit,
        })
    }

    pub(in crate::mutation::action) async fn before_write(
        &self,
        guarded: &mut GuardedTransaction<'_>,
        claims: &ActionClaimContext,
        binding: &ResolvedIdempotencyBinding,
    ) -> Result<()> {
        let mut locked = self.attempt.lock(guarded, self.presented, binding).await?;
        locked
            .require_prepared(|| self.decision(claims, binding))
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::mutation::action) async fn after_write(
        &self,
        guarded: &mut GuardedTransaction<'_>,
        claims: &ActionClaimContext,
        binding: &ResolvedIdempotencyBinding,
        held: &HeldResponse,
        written: &BTreeMap<(String, Uuid), CurrentRow>,
        entry: &AuditEntry,
        profile: &AuditProfile,
    ) -> Result<()> {
        // before_write took transaction locks. Recover the SAME native key,
        // which now includes our uncommitted application and result rows.
        let (locked, key) = self.attempt.load(guarded, self.presented, binding).await?;
        if !matches!(key, NativeKey::Applied(_)) {
            return Err(MutationError::Unavailable);
        }
        locked
            .record_link(held, written, entry, profile, || {
                self.decision(claims, binding)
            })
            .await
    }
}

const LOCK: &str = "SELECT pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))";

const LOAD: &str = "SELECT key_reference, binding_reference, association, association_application
       FROM registry_internal.registry_idempotency
      WHERE key_reference IN ($1::text || '/start', $1 || '/terminal', $1 || '/published')
        AND key_scope = 'association' AND result_kind = 'association'";

const APPLICATION_ID: &str =
    "SELECT app.application_id FROM registry_internal.registry_idempotency spent
       LEFT JOIN registry_internal.registry_immediate_action_applications app USING (key_reference)
      WHERE spent.key_reference = $1 AND spent.erased_at IS NULL
        AND spent.receipt_dropped_at IS NULL AND spent.receipt_expires_at > clock_timestamp()";

const APPEND: &str = "INSERT INTO registry_internal.registry_idempotency
         (key_reference, binding_reference, key_scope, result_kind,
          association, association_application)
     VALUES ($1, $2, 'association', 'association', $3, $4)";

const BUSY: &str = "SELECT EXISTS (
         SELECT 1 FROM registry_internal.registry_idempotency s
          WHERE s.key_scope = 'association'
            AND s.association #>> '{original,slot}' = $1
            AND s.association #>> '{event,kind}' IN ('prepared','fenced')
            AND s.association #>> '{original,root}' <> $2
            AND NOT EXISTS (
                SELECT 1 FROM registry_internal.registry_idempotency t
                JOIN registry_internal.registry_idempotency p
                  ON p.key_reference = (s.association #>> '{original,root}') || '/published'
                 AND p.binding_reference = t.binding_reference
                 AND p.association -> 'original' = t.association -> 'original'
                 AND p.association #>> '{event,kind}' = 'published'
                 AND p.association #> '{event,terminal}' =
                     jsonb_build_object('event', t.association -> 'event', 'application', NULL)
               WHERE t.key_reference = (s.association #>> '{original,root}') || '/terminal'
                 AND t.binding_reference = s.binding_reference
                 AND t.association -> 'original' = s.association -> 'original'
                 AND t.association #>> '{event,kind}' = 'stopped'
            )
     )";

const APPLICATION: &str =
    "SELECT app.application_id, app.result_count, r.effect_id, r.target_entity_id,
            r.target_record_id, r.target_record_revision, r.mutation_kind, r.action_id
       FROM registry_internal.registry_immediate_action_applications app
       JOIN registry_internal.registry_idempotency spent
            USING (key_reference, binding_reference, result_count)
       JOIN registry_internal.registry_immediate_action_results r USING (key_reference)
      WHERE app.key_reference = $1 AND app.binding_reference = $2 AND app.action_id = $3
        AND app.package_revision = $5
        AND spent.result_kind = 'immediate_action' AND spent.response_status = 200
        AND spent.response_body = $4 AND spent.erased_at IS NULL
        AND spent.receipt_dropped_at IS NULL AND spent.receipt_expires_at > clock_timestamp()";

#[test]
fn the_private_migration_and_owner_statements_parse_offline() {
    let draft = pg_query::parse(include_str!("draft.sql"), 0).unwrap();
    assert_eq!(draft.protobuf.stmts.len(), 1);
    assert!(draft.warnings.is_empty());
    for source in [LOCK, LOAD, APPLICATION_ID, APPEND, BUSY, APPLICATION]
        .into_iter()
        .chain(schema::INDEXES.iter().map(|index| index.statement))
    {
        let query = pg_query::parse(source, 0).unwrap();
        assert_eq!(query.protobuf.stmts.len(), 1);
        assert!(query.warnings.is_empty());
    }
}

#[test]
fn only_the_native_prevented_key_can_support_a_stopped_history() {
    let marker = StoredMutationResult {
        response: prevented_action_response().unwrap(),
        metadata: StoredResultMetadata::ImmediateAction { result_count: 0 },
    };
    assert_eq!(marker.response.body(), br#"{"settlement":"prevented"}"#);
    let stopped = NativeKey::read(Some(&marker), None).unwrap();
    assert_eq!(stopped, NativeKey::Prevented);
    assert!(stopped.check(&History::Missing).is_err());
    assert!(stopped.check(&History::Prepared).is_err());
    let application = Uuid::from_u128(9);
    assert!(NativeKey::read(Some(&marker), Some(application)).is_err());
    assert!(NativeKey::read(None, Some(application)).is_err());
    let vacant = NativeKey::read(None, None).unwrap();
    assert!(vacant.check(&History::Prepared).is_ok());
    for (status, body) in [
        (200, json!({"settlement":"prevented"})), // missing native content type
        (201, json!({"settlement":"prevented"})),
        (
            200,
            json!({"settlement":"prevented","applicationId":application}),
        ),
        (
            200,
            json!({"applicationId":application, "action":"a","results":{}}),
        ),
    ] {
        let held = StoredMutationResult {
            response: HeldResponse::from_json(status, &body, BTreeMap::new()).unwrap(),
            metadata: StoredResultMetadata::ImmediateAction { result_count: 0 },
        };
        assert!(NativeKey::read(Some(&held), None).is_err());
        let result = NativeKey::read(Some(&held), Some(application));
        if body.get("settlement").is_none() {
            assert_eq!(result.unwrap(), NativeKey::Applied(application));
        } else {
            assert!(result.is_err());
        }
    }
    let wrong_count = StoredMutationResult {
        metadata: StoredResultMetadata::ImmediateAction { result_count: 1 },
        ..marker
    };
    assert!(NativeKey::read(Some(&wrong_count), None).is_err());
}
