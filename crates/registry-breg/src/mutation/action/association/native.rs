// SPDX-License-Identifier: Apache-2.0

//! Exercise the compiled owner Action and its ordinary settlement in the same
//! transaction as each private marker. No peer service participates here.

use super::*;
use crate::postgres::{validate_invoke_target_boundaries, RuntimePool};

struct Call<'a> {
    owner: &'a MutationTransaction,
    registry: &'a CompiledRegistry,
    action: &'a CompiledAction,
    route: &'a str,
    claims: ActionClaimContext,
    targets: BTreeMap<String, Vec<RowBoundaryContext>>,
    inputs: ActionInputs,
    conditions: BTreeMap<String, String>,
    binding: ResolvedIdempotencyBinding,
}

impl<'a> Call<'a> {
    fn new(
        owner: &'a MutationTransaction,
        registry: &'a CompiledRegistry,
        name: &str,
        key: &str,
        values: Value,
        revision: Option<i64>,
    ) -> Self {
        let route = registry
            .actions()
            .routes
            .iter()
            .find(|r| r.action_id == name && r.kind == ActionRouteKind::Invoke)
            .unwrap()
            .id
            .as_str();
        let action = action_for_route(registry, name, route, ActionRouteKind::Invoke).unwrap();
        let grant = action
            .permissions
            .iter()
            .find(|p| p.profile_id == "operator")
            .unwrap();
        let claims = ActionClaimContext::new(
            name.to_owned(),
            "actor".into(),
            grant.profile_id.clone(),
            Some("operations".into()),
            grant.results.clone(),
        )
        .unwrap();
        let targets = grant
            .entity_target_locks()
            .map(|t| {
                (
                    t.entity_id.clone(),
                    vec![RowBoundaryContext::Equals {
                        field: "zone".into(),
                        value: "here".into(),
                    }],
                )
            })
            .collect();
        validate_action_claims(action, &claims, Operation::Invoke).unwrap();
        validate_invoke_target_boundaries(registry, action, &claims, &targets).unwrap();
        let inputs = validate_action_input(action, values.as_object().unwrap().clone()).unwrap();
        let conditions = revision
            .map(|v| {
                let token = action_condition_token(
                    owner.audit.profile(),
                    registry.registry_id(),
                    name,
                    "parent",
                    "subject",
                    inputs["parent"].as_str().unwrap(),
                    v,
                )
                .unwrap();
                BTreeMap::from([("parent".into(), token)])
            })
            .unwrap_or_default();
        validate_precondition_set(action, &conditions).unwrap();
        let binding = resolve_action_binding(
            owner.audit.profile(),
            &owner.idempotency,
            &ActionIdempotencyBinding {
                key,
                context: &claims,
                method: HttpMethod::Post,
                route: &action.route,
                package_revision: &owner.expected.activation_id,
                action_contract_fingerprint: &crate::record_contract::action_contract(
                    registry,
                    action,
                    claims.access_profile(),
                ),
                target_authority: &targets,
                result_effects: claims.result_effects(),
                canonical_request_digest: canonical_action_request_digest(
                    action,
                    &inputs,
                    &conditions,
                    &[],
                )
                .unwrap(),
                answer_digest: None,
            },
        )
        .unwrap();
        Self {
            owner,
            registry,
            action,
            claims,
            route,
            targets,
            inputs,
            conditions,
            binding,
        }
    }

    async fn transaction<'db>(&self, client: &'db mut Client) -> GuardedTransaction<'db> {
        begin_action_transaction_for_write(
            client,
            self.owner.lock_key,
            self.owner.lock_timeout,
            &self.owner.expected,
            &self.claims,
            self.claims.locks_membership(),
        )
        .await
        .unwrap()
    }

    async fn execute(
        &self,
        pool: &RuntimePool,
        posting: Option<&store::Posting<'_>>,
    ) -> Result<MutationOutcome> {
        let mut client = pool.get_for_test().await.unwrap();
        let correlation = RequestCorrelation::breg_created();
        let mut attempt = Some(
            self.owner
                .begin_action_boundary_audit(&self.claims, self.route, &correlation)
                .await?,
        );
        let mut candidate = None;
        let creates = reserve_action_create_ids(self.action)?;
        self.owner
            .execute_immediate_action_after_attempt(
                &mut client,
                self.registry,
                self.action,
                &self.claims,
                &self.targets,
                &self.inputs,
                None,
                &self.conditions,
                &self.binding,
                &creates,
                Uuid::new_v4(),
                self.route,
                &correlation,
                FaultControl::Disabled,
                tokio::time::Instant::now() + self.owner.lock_timeout,
                correlation.request_instant(),
                &mut candidate,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                posting,
                &mut attempt,
            )
            .await?
            .into_applied()
    }

    async fn stop(&self, pool: &RuntimePool, original: &Attempt) -> Result<MutationOutcome> {
        let mut client = pool.get_for_test().await.unwrap();
        let correlation = RequestCorrelation::breg_created();
        let mut attempt = Some(
            self.owner
                .begin_action_boundary_audit(&self.claims, self.route, &correlation)
                .await?,
        );
        let mut tx = self.transaction(&mut client).await;
        let (response, entry) = self
            .owner
            .recover_action_receipt(
                &mut tx,
                self.registry,
                self.action,
                &self.claims,
                &self.targets,
                &self.binding,
                self.route,
                &correlation,
                ActionIntent::SettleReceipt,
            )
            .await?
            .ok_or(MutationError::Unavailable)?;
        if !response.replayed() {
            original
                .record_stop(
                    &mut tx,
                    &original.matched,
                    Reason::Cancelled,
                    store::Settlement {
                        binding: &self.binding,
                        operation: self.route,
                        correlation: &correlation,
                        entry: &entry,
                    },
                )
                .await?;
        }
        check_current_action_grant(&self.claims)?;
        self.owner
            .commit_and_answer(
                tx,
                &mut attempt,
                None,
                CommitWitness::stored_result(&self.binding),
                vec![entry],
            )
            .await?;
        Ok(response)
    }

    fn selection(&self, parent: Uuid, selection: Intent, slot: Uuid, revision: i64) -> Attempt {
        let mut plan = initial().plan;
        plan.changes
            .insert("updated".into(), ("subject".into(), parent, revision));
        Attempt::new(
            selection,
            id(9),
            slot,
            &self.binding,
            &self.claims,
            &self.owner.expected.activation_id,
            plan,
        )
        .unwrap()
    }

    async fn prepare(&self, pool: &RuntimePool, a: &Attempt) -> Result<Resolution> {
        let mut client = pool.get_for_test().await.unwrap();
        let tx = self.transaction(&mut client).await;
        Ok(a.prepare(tx, &a.matched, &self.binding, || {
            Ok(store::Current {
                claims: &self.claims,
                native: &self.binding,
                upper: 100,
                limit: 4000,
            })
        })
        .await?
        .kind)
    }

    async fn resolve(
        &self,
        pool: &RuntimePool,
        a: &Attempt,
        replay: Option<&MutationOutcome>,
    ) -> Result<Resolution> {
        let mut client = pool.get_for_test().await.unwrap();
        let mut tx = self.transaction(&mut client).await;
        // A previous response is only a comparison value. Authorize the
        // disclosure again in the exact transaction that reads the link.
        let Some(expected) = replay else {
            let locked = a.lock(&mut tx, &a.matched, &self.binding).await?;
            return Ok(locked.resolve(None).await?.kind);
        };
        let correlation = RequestCorrelation::breg_created();
        let request = self
            .owner
            .begin_action_boundary_audit(&self.claims, self.route, &correlation)
            .await?;
        let (fresh, entry) = self
            .owner
            .recover_action_receipt(
                &mut tx,
                self.registry,
                self.action,
                &self.claims,
                &self.targets,
                &self.binding,
                self.route,
                &correlation,
                ActionIntent::LookupReceipt,
            )
            .await?
            .ok_or(MutationError::Unavailable)?;
        if !expected.replayed() || fresh != *expected {
            return Err(MutationError::Conflict);
        }
        let locked = a.lock(&mut tx, &a.matched, &self.binding).await?;
        let kind = locked.resolve(Some(&fresh)).await?.kind;
        check_current_action_grant(&self.claims)?;
        tx.commit()
            .await
            .map_err(|_may_quote_database_detail| MutationError::CommitUnresolved)?;
        self.owner.audit.append(entry).await.map_err(|error| {
            tracing::error!(%error, "receipt lookup audit response was unavailable");
            MutationError::CommitUnresolved
        })?;
        drop(request);
        check_current_action_grant(&self.claims)?;
        Ok(kind)
    }

    async fn recover(&self, pool: &RuntimePool, a: &Attempt) -> Result<Option<recovery::Accepted>> {
        let mut client = pool.get_for_test().await.unwrap();
        let tx = self.transaction(&mut client).await;
        a.recover_publication(
            tx,
            &a.matched,
            &self.binding,
            &self.owner.audit,
            registry_platform_config::Posture::Production,
        )
        .await
    }

    async fn publish(
        &self,
        pool: &RuntimePool,
        a: &Attempt,
        accepted: &recovery::Accepted,
    ) -> Result<()> {
        let mut client = pool.get_for_test().await.unwrap();
        let mut tx = self.transaction(&mut client).await;
        a.lock(&mut tx, &a.matched, &self.binding)
            .await?
            .record_publication(accepted)
            .await?;
        tx.commit()
            .await
            .map_err(|_may_quote_database_detail| MutationError::CommitUnresolved)
    }
}

fn body(answer: &MutationOutcome) -> Value {
    serde_json::from_slice(answer.response().body()).unwrap()
}

pub(super) async fn run(
    db: &harness::TestDatabase,
    registry: &CompiledRegistry,
    open: impl AsyncFn() -> MutationTransaction,
) {
    let owner = open().await;
    let pool = db.runtime_config.build_pool().unwrap();
    let start = Call::new(
        &owner,
        registry,
        "start",
        "first",
        json!({"zone":"here"}),
        None,
    );
    let opened = start.execute(&pool, None).await.unwrap();
    let parent = uuid(
        body(&opened)["results"]["opened"]["recordId"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    drop(pool);
    let cancelled = stopped_first(db, registry, owner, parent, &open).await;
    let owner = open().await;
    let pool = db.runtime_config.build_pool().unwrap();
    let values = json!({"parent":parent,"zone":"here","local":intent().scope});
    let attach = Call::new(
        &owner,
        registry,
        "attach",
        "second",
        values.clone(),
        Some(1),
    );
    let a = attach.selection(parent, intent(), id(10), 1);
    let current = |presented: &Match| {
        if *presented == a.matched {
            Ok((200, 4000))
        } else {
            Err(MutationError::Conflict)
        }
    };
    let posting = store::Posting {
        attempt: &a,
        presented: &a.matched,
        current: &current,
    };
    assert!(attach.execute(&pool, Some(&posting)).await.is_err());
    assert_eq!(
        attach.prepare(&pool, &a).await.unwrap(),
        Resolution::Prepared
    );
    // A missing decision and a decision that ceases to hold after the
    // native results are staged both leave the same preparation pending.
    let refuse = |_: &Match| Err(MutationError::PreconditionFailed);
    let denied = store::Posting {
        current: &refuse,
        ..posting
    };
    assert!(matches!(
        attach.execute(&pool, Some(&denied)).await,
        Err(MutationError::PreconditionFailed)
    ));
    let checks = std::sync::atomic::AtomicUsize::new(0);
    let expire = |_: &Match| {
        let now = if checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            200
        } else {
            4000
        };
        Ok((now, 4000))
    };
    let expired = store::Posting {
        current: &expire,
        ..posting
    };
    assert!(matches!(
        attach.execute(&pool, Some(&expired)).await,
        Err(MutationError::PreconditionFailed)
    ));
    assert_eq!(
        attach.resolve(&pool, &a, None).await.unwrap(),
        Resolution::Pending
    );
    let (result, concurrent) = compete(db, &pool, &attach, &posting, false).await;
    let result = result.unwrap();
    let concurrent = concurrent.unwrap();
    assert!(concurrent.replayed());
    assert_eq!(body(&result), body(&concurrent));
    assert!(!result.replayed());
    let record = body(&result);
    assert_eq!(record["results"]["updated"]["recordId"], parent.to_string());
    assert_eq!(record["results"]["updated"]["revision"], 2);
    assert_eq!(record["results"]["created"]["revision"], 1);
    // Lose both the process-local owner and its pool after the effect
    // committed, before recording any publication.
    drop(pool);
    drop(owner);
    let owner = open().await;
    let pool = db.runtime_config.build_pool().unwrap();
    let attach = Call::new(&owner, registry, "attach", "second", values, Some(1));
    let a = attach.selection(parent, intent(), id(10), 1);
    let accepted = attach.recover(&pool, &a).await.unwrap().unwrap();
    assert!(attach.publish(&pool, &a, &cancelled).await.is_err());
    assert_eq!(owner.audit.writer().durable_writes(), 0);
    let replay = attach.stop(&pool, &a).await.unwrap();
    assert!(replay.replayed());
    assert_eq!(body(&replay), record);
    assert_eq!(
        attach.resolve(&pool, &a, Some(&replay)).await.unwrap(),
        Resolution::Unknown
    );
    let (one, another) = tokio::join!(
        attach.publish(&pool, &a, &accepted),
        attach.publish(&pool, &a, &accepted),
    );
    one.unwrap();
    another.unwrap();
    assert!(attach.recover(&pool, &a).await.unwrap().is_none());
    assert_eq!(
        attach.resolve(&pool, &a, None).await.unwrap(),
        Resolution::Unknown
    );
    let linked = attach.resolve(&pool, &a, Some(&replay)).await.unwrap();
    assert!(matches!(linked, Resolution::Linked(_)));

    let finish = Call::new(
        &owner,
        registry,
        "finish",
        "last",
        json!({"parent":parent,"local":intent().scope}),
        Some(2),
    );
    let closure = finish.execute(&pool, None).await.unwrap();
    assert_ne!(body(&closure)["applicationId"], record["applicationId"]);
    assert_eq!(body(&closure)["results"]["closed"]["revision"], 3);
    let repeat_close = finish.execute(&pool, None).await.unwrap();
    assert!(repeat_close.replayed());
    assert_eq!(body(&repeat_close), body(&closure));
    let late = attach.stop(&pool, &a).await.unwrap();
    assert!(late.replayed());
    assert_eq!(
        attach.resolve(&pool, &a, Some(&late)).await.unwrap(),
        linked
    );
}

// Hold the original Action key until both operations are queued on it. The
// sessions are separate; no timing sleep determines who wins the transaction.
async fn compete(
    db: &harness::TestDatabase,
    pool: &RuntimePool,
    call: &Call<'_>,
    posting: &store::Posting<'_>,
    stop_first: bool,
) -> (Result<MutationOutcome>, Result<MutationOutcome>) {
    let mut blocker = pool.get_for_test().await.unwrap();
    let guard = call.transaction(&mut blocker).await;
    assert!(lock_and_load(guard.transaction(), &call.binding)
        .await
        .unwrap()
        .is_none());
    // Both observations must complete within the first waiter's lock budget.
    let deadline = tokio::time::Instant::now() + call.owner.lock_timeout;
    let queued = |count: i64| async move {
        tokio::time::timeout_at(deadline, async {
            loop {
                let n: i64 = db.admin.query_one(
                    "SELECT count(*) FROM pg_catalog.pg_locks
                      WHERE database = (SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
                        AND locktype='advisory' AND NOT granted",
                    &[],
                ).await.unwrap().get(0);
                if n >= count { return; }
                tokio::task::yield_now().await;
            }
        }).await.expect("both native contenders reached the key");
    };
    let (write, settle, ()) = tokio::join!(
        async {
            if stop_first {
                queued(1).await;
            }
            call.execute(pool, Some(posting)).await
        },
        async {
            if !stop_first {
                queued(1).await;
            }
            call.stop(pool, posting.attempt).await
        },
        async {
            queued(2).await;
            guard.rollback().await.unwrap();
        },
    );
    (write, settle)
}

async fn stopped_first(
    db: &harness::TestDatabase,
    registry: &CompiledRegistry,
    owner: MutationTransaction,
    parent: Uuid,
    open: &impl AsyncFn() -> MutationTransaction,
) -> recovery::Accepted {
    let pool = db.runtime_config.build_pool().unwrap();
    let original = Intent {
        attempt: id(31),
        scope: id(32),
        generation: id(33),
        selection: id(34),
        ..intent()
    };
    let request = json!({"parent":parent,"zone":"here","local":original.scope});
    let call = Call::new(
        &owner,
        registry,
        "attach",
        "cancel",
        request.clone(),
        Some(1),
    );
    let a = call.selection(parent, original, id(35), 1);
    assert_eq!(call.prepare(&pool, &a).await.unwrap(), Resolution::Prepared);
    let current = |_: &Match| Ok((200, 4000));
    let posting = store::Posting {
        attempt: &a,
        presented: &a.matched,
        current: &current,
    };
    let (write, settled) = compete(db, &pool, &call, &posting, true).await;
    assert!(matches!(write, Err(MutationError::IdempotencyConflict)));
    let settlement = settled.unwrap();
    assert!(!settlement.replayed());
    assert_eq!(body(&settlement), json!({"settlement":"prevented"}));
    let next = Call::new(&owner, registry, "attach", "next", request.clone(), Some(1));
    let replacement = Intent {
        attempt: id(36),
        selection: id(37),
        generation: id(38),
        ..original
    };
    let b = next.selection(parent, replacement, id(35), 1);
    assert_eq!(
        call.resolve(&pool, &a, None).await.unwrap(),
        Resolution::Unknown
    );
    assert!(matches!(
        next.prepare(&pool, &b).await,
        Err(MutationError::Conflict)
    ));
    drop(pool);
    drop(owner);
    let owner = open().await;
    let restart = db.runtime_config.build_pool().unwrap();
    let call = Call::new(
        &owner,
        registry,
        "attach",
        "cancel",
        request.clone(),
        Some(1),
    );
    let a = call.selection(parent, original, id(35), 1);
    let next = Call::new(&owner, registry, "attach", "next", request.clone(), Some(1));
    let b = next.selection(parent, replacement, id(35), 1);
    let accepted = call.recover(&restart, &a).await.unwrap().unwrap();
    call.publish(&restart, &a, &accepted).await.unwrap();
    assert_eq!(owner.audit.writer().durable_writes(), 0);
    assert_eq!(
        call.resolve(&restart, &a, None).await.unwrap(),
        Resolution::Stopped(Reason::Cancelled)
    );
    assert!(call.stop(&restart, &a).await.unwrap().replayed());
    assert_eq!(
        next.prepare(&restart, &b).await.unwrap(),
        Resolution::Prepared
    );
    let reused = next.selection(
        parent,
        Intent {
            attempt: id(39),
            generation: original.generation,
            ..replacement
        },
        id(40),
        1,
    );
    let other = Call::new(&owner, registry, "attach", "other", request, Some(1));
    let old_generation = other.selection(
        parent,
        Intent {
            attempt: id(39),
            generation: original.generation,
            ..replacement
        },
        id(40),
        1,
    );
    assert!(other.prepare(&restart, &old_generation).await.is_err());
    assert!(next.prepare(&restart, &reused).await.is_err());
    assert_eq!(
        next.resolve(&restart, &b, None).await.unwrap(),
        Resolution::Pending
    );
    accepted
}
