// SPDX-License-Identifier: Apache-2.0
//! An officer can admit one continuation of the original, closed review.
//! Network checks precede the admission lock. The handover and new outbox
//! entry commit together, so a competing authorization returns the same run.
use super::*;
use crate::{
    access::Caller,
    definition::{
        Call, CallAs, CompletionReference, FollowUp, LateDecision, Mapping, Reference, Workflow,
    },
    protocol::{AdapterSet, CompletionObservation, Operation},
    reason::{CoordinatorReason, CoordinatorReasonCode},
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_yaml::LocalId;
use serde_json::json;

pub(crate) struct Plan<'a> {
    digest: &'a str,
    read: &'a Call,
    review: &'a Call,
    reference: &'a CompletionReference,
    approved: &'a str,
    rejected: &'a str,
}

fn action<'a>(flow: &'a Workflow, step: &str, kind: Operation) -> Option<(&'a Call, &'a str)> {
    let Step::Call {
        call,
        next,
        on_failure: None,
        on_declared_refusal: None,
        ..
    } = flow.steps.get(step)?
    else {
        return None;
    };
    (call.operation == kind && call.call_as == CallAs::Service).then_some((call, next))
}

impl LateDecision {
    /// Recognize the two bounded suffixes once, for both source and snapshots.
    /// No arbitrary restart point, loop or supplied decision is executable.
    pub(crate) fn plan<'a>(&self, flow: &'a Workflow, end: &str) -> Option<Plan<'a>> {
        if flow.acting_for.is_some()
            || flow.service_deadline.is_some()
            || !flow.correction_routes.is_empty()
            || !(1..=31_536_000).contains(&self.limit_seconds)
            || LocalId::new(self.policy.as_str()).is_err()
            || !crate::definition::valid_field_name(&self.status_field)
            || !flow.completion_cutoffs.contains(&self.from)
        {
            return None;
        }
        let (read, _) = action(flow, &flow.start, Operation::ReadRecord)?;
        let Step::WaitFor {
            wait_for,
            next,
            on_timeout: Some(target),
            ..
        } = flow.steps.get(&self.from)?
        else {
            return None;
        };
        let (review, wait) = action(flow, &wait_for.step, Operation::SubmitReviewRequest)?;
        // The only prior service call may compute the digest of this record.
        // Running an arbitrary service before authorization is not supported.
        let Step::Call {
            input: Mapping::Function { inputs, .. },
            ..
        } = flow.steps.get(&wait_for.step)?
        else {
            return None;
        };
        let Reference::Step {
            step: digest,
            path: None,
        } = inputs.get("digest")?
        else {
            return None;
        };
        let (_, destination) = action(flow, digest, Operation::InvokeServiceFunction)?;
        if destination != wait_for.step
            || !matches!(inputs.get("record"),Some(Reference::Step {step,path:None}) if step==&flow.start)
        {
            return None;
        }
        if target != end
            || wait != self.from
            || flow
                .steps
                .values()
                .flat_map(Step::edges)
                .filter(|(_, to)| *to == end)
                .count()
                != 1
        {
            return None;
        }
        let Step::Choose {
            choose:
                Mapping::Reference(Reference::Step {
                    step,
                    path: Some(path),
                }),
            cases,
        } = flow.steps.get(next)?
        else {
            return None;
        };
        if step != wait || path != "/status" {
            return None;
        }
        let approved = cases.get("approved")?;
        let rejected = cases.get("rejected")?;
        let (_, approve) = action(flow, approved, Operation::InvokeServiceFunction)?;
        let mut actions = std::collections::BTreeSet::new();
        for name in [approve, rejected.as_str()] {
            let (write, finish) = action(flow, name, Operation::InvokeBregAction)?;
            if write.connection != read.connection
                || flow.follow_up.contains_key(finish)
                || !matches!(flow.steps.get(finish), Some(Step::Finish { .. }))
                || !actions.insert(
                    &flow
                        .operations
                        .get(&write.alias)?
                        .action
                        .as_ref()?
                        .action_id,
                )
            {
                return None;
            }
            if flow.unchanged_records.get(name) != Some(&flow.start)
                || flow.guarded_target(name, &flow.start).is_none()
            {
                return None;
            }
        }
        Some(Plan {
            digest,
            read,
            review,
            reference: wait_for,
            approved,
            rejected,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Disposition {
    pub(super) parent: Uuid,
    pub(super) ending: String,
    policy: String,
    profile: String,
    grant: String,
    read: CallRequest,
    actor: String,
    reason: Value,
}

impl Disposition {
    pub(crate) fn allowed(&self, adapters: &dyn AdapterSet, definition: &Definition) -> bool {
        adapters
            .late_decision_grant(
                &definition.workflow.id,
                &self.policy,
                &self.profile,
                &definition.digest,
            )
            .as_ref()
            == Some(&self.grant)
    }
    pub(crate) async fn current(&self, adapters: &dyn AdapterSet, record: &Value) -> bool {
        self.read.verify_record(adapters, record).await.is_ok()
    }
    pub(crate) fn matches_receipt(
        &self,
        flow: &Workflow,
        call: &Call,
        record: &Value,
        value: &Value,
    ) -> bool {
        self.read.matches_record(record) && flow.target_receipt_matches(call, record, value)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Linked {
    work: FollowUp,
    continuation: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed: Option<Value>,
}

fn blocked() -> CoordinatorError {
    refused("handover-refused","Check the original request, office policy, decision availability and current application. Keep this handover open until the source confirms the outcome.")
}

impl Store {
    pub(super) fn handover(
        &self,
        run: Uuid,
        step: &str,
        body: &Value,
    ) -> Result<(FollowUp, Option<Uuid>, bool)> {
        let value: Value = self.open_value(run, "follow-up", step, body)?;
        if value.get("continuation").is_some() {
            let linked: Linked = serde_json::from_value(value).map_err(unavailable)?;
            Ok((
                linked.work,
                Some(linked.continuation),
                linked.confirmed.is_some(),
            ))
        } else {
            Ok((
                serde_json::from_value(value).map_err(unavailable)?,
                None,
                false,
            ))
        }
    }

    pub(crate) async fn accept_late_decision(
        &self,
        run: Uuid,
        caller: &Caller,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
    ) -> Result<Uuid> {
        Self::operator(&caller.actor)?;
        if reason.reason_code != CoordinatorReasonCode::Other || reason.operator_reference.is_none()
        {
            return Err(blocked());
        }
        self.audited(
            "accept-late-decision",
            &caller.actor,
            Some(run),
            Some(reason),
            self.admit_decision(run, caller, reason, adapters),
        )
        .await
    }

    async fn admit_decision(
        &self,
        run: Uuid,
        caller: &Caller,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
    ) -> Result<Uuid> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.require_unheld(&tx).await?;
        let row=tx.query_opt(&format!(
            "SELECT w.step,w.body,r.snapshot,r.outputs,r.input,r.binding_digest,r.input_digest,r.workflow_id,r.definition_digest,w.state
             FROM {0}.runs r JOIN {0}.run_work w USING(run_id)
             WHERE r.run_id=$1 AND r.state='finished' AND r.step=w.step AND w.visit=0
               AND r.payload_erased_at IS NULL AND NOT r.restore_review_required
               AND r.failure_code IS DISTINCT FROM '{DEFINITION_REFUSED}'
               AND NOT EXISTS (SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND (j.uncertain OR j.state IN ('pending','leased','unknown')))
               AND NOT EXISTS (SELECT 1 FROM {0}.run_work m WHERE m.run_id=r.run_id AND m.state='unknown')",self.namespace),&[&run])
            .await.map_err(unavailable)?.ok_or_else(blocked)?;
        let end: &str = row.get(0);
        let body: Value = row.get(1);
        let (work, link, _) = self.handover(run, end, &body)?;
        let policy = work.late_decision.as_ref().ok_or_else(blocked)?;
        let workflow: &str = row.get(7);
        let grant = adapters
            .late_decision_grant(workflow, &policy.policy, &caller.profile, row.get(8))
            .ok_or_else(|| {
                refused(
                    "access.denied",
                    "The responsible office must authorize this decision.",
                )
                .failing(FailedCheck::Operation)
            })?;
        if let Some(link) = link {
            return Ok(link);
        }
        if row.get::<_, &str>(9) != "open" {
            return Err(blocked());
        }
        let RunSnapshot::Unpaired(snapshot) =
            self.open_value(run, "snapshot", "", &row.get::<_, Value>(2))?
        else {
            return Err(blocked());
        };
        let definition = self.definition(&snapshot)?;
        let flow = &definition.workflow;
        let binding: &str = row.get(5);
        if workflow != flow.id
            || row.get::<_, &str>(8) != definition.digest
            || binding != adapters.binding_digest_for(flow)
            || flow.follow_up.get(end) != Some(&work)
        {
            return Err(blocked());
        }
        let plan = policy.plan(flow, end).ok_or_else(blocked)?;
        let mut saved: StoredOutputs =
            self.open_value(run, "outputs", "", &row.get::<_, Value>(3))?;
        let input: Value = self.open_value(run, "input", "", &row.get::<_, Value>(4))?;
        let mut commands = BTreeMap::new();
        for item in tx.query(&format!("SELECT step,command FROM {}.jobs WHERE run_id=$1 AND state='delivered' AND command IS NOT NULL",self.namespace),&[&run]).await.map_err(unavailable)?{
            let step:String=item.get(0);
            let command:FrozenCommand=self.open_value(run,"command",&step,&item.get::<_,Value>(1))?;
            if step!=flow.start && step!=plan.reference.step && step!=plan.digest {return Err(blocked())}
            commands.insert(step,command);
        }
        let read = commands.get(&flow.start).ok_or_else(blocked)?;
        let review = commands.get(&plan.reference.step).ok_or_else(blocked)?;
        let record = saved.outputs.get(&flow.start).ok_or_else(blocked)?;
        let accepted = saved
            .outputs
            .get(&plan.reference.step)
            .ok_or_else(blocked)?;
        let subject = &accepted["subject"];
        let digest = saved.outputs.get(plan.digest).ok_or_else(blocked)?;
        if subject["digest"] != digest["digest"] {
            return Err(blocked());
        }
        if !read.matches_call(&definition, plan.read)
            || !read.request().matches_record(record)
            || !review.matches_call(&definition, plan.review)
            || subject != &review.request().input["subject"]
            || subject["id"] != record["data"]["recordId"]
            || subject["version"] != record["data"]["revisionId"]
            || subject["type"] != record["meta"]["recordTypeId"]
            || subject["source"] != plan.read.connection
            || subject["digest"].as_str().is_none()
            || !policy.submitted(record)
            || saved.outputs.contains_key(&policy.from)
        {
            return Err(blocked());
        }
        tx.commit().await.map_err(unavailable)?;
        drop(client);
        let mut evidence = json!({});
        reason.name_in(&mut evidence);
        let authority = Disposition {
            parent: run,
            ending: end.to_owned(),
            policy: policy.policy.clone(),
            profile: caller.profile.clone(),
            grant,
            read: read.request().clone(),
            actor: self.reference("actor-v1", &self.owner(&caller.actor)?),
            reason: evidence,
        };
        let completion = definition.completion(plan.reference)?;
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            let CompletionObservation::Settled(value) = adapters
                .observe_completion(review.request(), accepted, completion)
                .await
            else {
                return Err(blocked());
            };
            if definition
                .completion_contract(plan.reference)?
                .check(&value)
                .is_err()
                || ["requestId", "policy", "subject", "submissionDigest"]
                    .iter()
                    .any(|key| value[*key] != accepted[*key])
                || value["outcome"] != value["status"]
                || !matches!(value["status"].as_str(), Some("approved" | "rejected"))
                || !authority.current(adapters, record).await
            {
                return Err(blocked());
            }
            Ok(value)
        })
        .await
        .map_err(|_| blocked())??;
        let entry = if result["status"] == "approved" {
            plan.approved
        } else {
            plan.rejected
        };
        let completed =
            crate::definition::parse_timestamp(&result["completedAt"]).map_err(|_| blocked())?;
        let until =
            crate::definition::parse_timestamp(&result["availableUntil"]).map_err(|_| blocked())?;
        saved.outputs.insert(policy.from.clone(), result);

        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.lock_admission(&tx).await?;
        self.require_unheld(&tx).await?;
        let current=tx.query_opt(&format!("SELECT w.body,w.state,clock_timestamp() FROM {0}.runs r JOIN {0}.run_work w USING(run_id)
            WHERE r.run_id=$1 AND w.visit=0 AND NOT r.restore_review_required AND r.state='finished'
            AND r.snapshot=$2 AND r.outputs=$3 AND r.input=$4 AND r.binding_digest=$5
            AND r.failure_code IS DISTINCT FROM '{DEFINITION_REFUSED}' FOR UPDATE OF r,w",self.namespace),
            &[&run,&row.get::<_,Value>(2),&row.get::<_,Value>(3),&row.get::<_,Value>(4),&binding]).await.map_err(unavailable)?.ok_or_else(blocked)?;
        let latest: Value = current.get(0);
        if let Some(child) = self.handover(run, end, &latest)?.1 {
            return Ok(child);
        }
        let now: DateTime<Utc> = current.get(2);
        if latest != body
            || current.get::<_, &str>(1) != "open"
            || completed > now
            || until <= now
            || !authority.allowed(adapters, &definition)
        {
            return Err(blocked());
        }
        let deadline = until.min(now + chrono::Duration::seconds(policy.limit_seconds.into()));
        let child = Uuid::new_v4();
        let identity = self.security.keys.commitment(
            "late-decision",
            &[self.security.database_id.as_bytes(), run.as_bytes()],
        );
        let sealed = self.seal(
            child,
            "snapshot",
            "",
            &RunSnapshot::Continuation {
                definition: snapshot,
                authority: Box::new(authority),
            },
        )?;
        let checkpoint = self.seal(child, "outputs", "", &saved)?;
        let original = self.seal(child, "input", "", &input)?;
        let stop_office = self.office_key(&work.office);
        let linked = self.seal(
            run,
            "follow-up",
            end,
            &Linked {
                work,
                continuation: child,
                confirmed: None,
            },
        )?;
        tx.execute(&format!("INSERT INTO {}.runs (run_id,start_identity,input_digest,owner_hash,workflow_id,workflow_version,definition_digest,snapshot,input,binding_digest,step,admitted_at,deadline_at,outputs,stop_office) VALUES($1,$2,$3,$2,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",self.namespace),
            &[&child,&identity,&row.get::<_,&str>(6),&flow.id,&flow.version,&definition.digest,&sealed,&original,&binding,&entry,&now,&deadline,&checkpoint,&stop_office]).await.map_err(unavailable)?;
        enqueue(
            &tx,
            &self.table,
            &JobKey::new(child, entry.to_owned()).map_err(unavailable)?,
            None,
        )
        .await
        .map_err(unavailable)?;
        tx.execute(
            &format!(
                "UPDATE {}.jobs SET workflow_id=$2 WHERE run_id=$1",
                self.namespace
            ),
            &[&child, &flow.id],
        )
        .await
        .map_err(unavailable)?;
        tx.execute(
            &format!(
                "UPDATE {}.run_work SET body=$2 WHERE run_id=$1 AND visit=0",
                self.namespace
            ),
            &[&run, &linked],
        )
        .await
        .map_err(unavailable)?;
        self.note_action(
            &tx,
            run,
            end,
            "accept-late-decision",
            Some(&caller.actor),
            Some(reason),
        )
        .await
        .map_err(unavailable)?;
        self.note_start(&tx, child, entry, history::cause::LATE_DECISION)
            .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(child)
    }

    /// Record the owning office's external disposition and separate notice.
    /// Neither reference substitutes for a possibly dispatched Action.
    pub(crate) async fn resolve_late_decision(
        &self,
        run: Uuid,
        caller: &Caller,
        reason: &CoordinatorReason,
        notice: &crate::reason::OperatorReference,
        adapters: &dyn AdapterSet,
    ) -> Result<RunInspection> {
        Self::operator(&caller.actor)?;
        let outcome = reason.operator_reference.as_ref().ok_or_else(blocked)?;
        if outcome.as_str() == notice.as_str() {
            return Err(refused(
                "request.invalid",
                "Supply distinct references for the office outcome and the notice receipt.",
            ));
        }
        self.audited("resolve-late-decision",&caller.actor,Some(run),Some(reason),async {
            let mut client=self.client().await.map_err(unavailable)?;
            let tx=client.transaction().await.map_err(unavailable)?;
            self.require_unheld(&tx).await?;
            let row=tx.query_opt(&format!("SELECT w.step,w.body,r.workflow_id,r.snapshot,r.binding_digest
                FROM {0}.runs r JOIN {0}.run_work w USING(run_id)
                WHERE r.run_id=$1 AND w.visit=0 AND w.state='open' AND r.step=w.step
                AND r.state='finished' AND NOT r.restore_review_required
                AND r.failure_code IS DISTINCT FROM '{DEFINITION_REFUSED}'
                AND NOT EXISTS (SELECT 1 FROM {0}.run_work m WHERE m.run_id=r.run_id AND m.state='unknown')
                AND NOT EXISTS (SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND (j.uncertain OR j.state IN ('pending','leased','unknown')))
                FOR UPDATE OF r,w",self.namespace),&[&run]).await.map_err(unavailable)?.ok_or_else(blocked)?;
            let end:&str=row.get(0);
            let (work,child,confirmed)=self.handover(run,end,&row.get::<_,Value>(1))?;
            let policy=work.late_decision.as_ref().ok_or_else(blocked)?;
            let snapshot:RunSnapshot=self.open_value(run,"snapshot","",&row.get::<_,Value>(3))?;
            let definition=self.definition(&snapshot)?;
            if adapters.late_decision_grant(row.get(2),&policy.policy,&caller.profile,&definition.digest).is_none(){
                return Err(refused("access.denied","Only the designated office can record this disposition.").failing(FailedCheck::Operation))
            }
            if definition.workflow.follow_up.get(end)!=Some(&work) || row.get::<_,&str>(4)!=adapters.binding_digest_for(&definition.workflow){
                return Err(blocked())
            }
            if let Some(child)=child {
                // Only an irrevocably stopped child or a confirmed receipt
                // can be retired. NOWAIT avoids reversing the worker lock
                // order while a receipt is being recorded.
                let child_state=tx.query_opt(&format!("SELECT r.state FROM {0}.runs r
                    WHERE r.run_id=$1 AND r.state IN ('finished','expired','cancelled','cancelled-after-effect')
                    AND NOT r.restore_review_required
                    AND NOT EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND (j.uncertain OR j.state IN ('pending','leased','unknown')))
                    FOR UPDATE NOWAIT",self.namespace),&[&child]).await.map_err(|_|blocked())?.ok_or_else(blocked)?;
                if !confirmed {
                    let writes=definition.workflow.steps.iter().filter_map(|(k,s)|
                        matches!(s,Step::Call{call,..} if call.operation==Operation::InvokeBregAction).then_some(k.as_str())).collect::<Vec<_>>();
                    // An attempt includes preparation and the final read. A
                    // revision mismatch stops before dispatch. The lock above
                    // already excludes uncertain or still-active attempts.
                    let possible:bool=tx.query_one(&format!("SELECT EXISTS(SELECT 1 FROM {}.jobs WHERE run_id=$1 AND step=ANY($2) AND (state='delivered' OR receipt_expired))",self.namespace),&[&child,&writes]).await.map_err(unavailable)?.get(0);
                    if possible || child_state.get::<_,&str>(0)=="finished"{return Err(blocked())}
                }
            }
            let evidence=json!({"actorRef":self.reference("actor-v1",&self.owner(&caller.actor)?),
                "outcomeReference":outcome.as_str(),"noticeReference":notice.as_str(),"continuation":child,"registerConfirmed":confirmed});
            self.note_action(&tx,run,end,"resolve-late-decision",Some(&caller.actor),Some(reason)).await.map_err(unavailable)?;
            self.close_handover(&tx,run,end,ResolvedBy::Person,&evidence).await.map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            self.inspect(run,row.get(4)).await
        }).await
    }

    pub(super) async fn close_disposition(
        &self,
        tx: &Transaction<'_>,
        child: Uuid,
        authority: &Disposition,
        value: &Value,
    ) -> std::result::Result<(), DispatchError> {
        let row=tx.query_one(&format!("SELECT w.body,r.deadline_at<=clock_timestamp() FROM {0}.run_work w JOIN {0}.runs r ON r.run_id=$3
            WHERE w.run_id=$1 AND w.step=$2 AND w.state='open' AND w.visit=0 FOR UPDATE OF w",self.namespace),&[&authority.parent,&authority.ending,&child]).await?;
        if self
            .handover(authority.parent, &authority.ending, &row.get::<_, Value>(0))
            .map_err(|_| DispatchError::Unavailable)?
            .1
            != Some(child)
        {
            return Err(DispatchError::Unavailable);
        }
        let proof = json!({"actorRef":authority.actor,"reason":authority.reason,"continuation":child,"receipt":value});
        if row.get::<_, bool>(1) {
            // The office still owes an explanation after a missed deadline.
            // Retain the actual receipt even if the child is later erased.
            let mut linked: Linked = self
                .open_value(
                    authority.parent,
                    "follow-up",
                    &authority.ending,
                    &row.get::<_, Value>(0),
                )
                .map_err(|_| DispatchError::Unavailable)?;
            linked.confirmed = Some(proof);
            let body = self
                .seal(authority.parent, "follow-up", &authority.ending, &linked)
                .map_err(|_| DispatchError::Unavailable)?;
            tx.execute(
                &format!(
                    "UPDATE {}.run_work SET body=$2 WHERE run_id=$1 AND visit=0",
                    self.namespace
                ),
                &[&authority.parent, &body],
            )
            .await?;
            return Ok(());
        }
        self.close_handover(
            tx,
            authority.parent,
            &authority.ending,
            ResolvedBy::Service,
            &proof,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::CallOutcome;

    struct Register(Value);

    #[async_trait::async_trait]
    impl AdapterSet for Register {
        fn binding_digest(&self) -> &str {
            "permits"
        }

        async fn call(&self, _: &CallRequest) -> CallOutcome {
            CallOutcome::Success(self.0.clone())
        }
    }

    #[tokio::test]
    async fn record_read_agreement_cannot_redirect_a_retained_decision() {
        let mut disposition = Disposition {
            parent: Uuid::new_v4(),
            ending: "closed".into(),
            policy: "accept-late".into(),
            profile: "operator".into(),
            grant: "original".into(),
            read: CallRequest {
                connection: "permits".into(),
                operation: Operation::ReadRecord,
                input: json!({"collection":"applications","recordId":"a"}),
                idempotency_key: None,
                operation_contract: None,
            },
            actor: "officer".into(),
            reason: json!({}),
        };
        let saved =
            json!({"data":{"recordId":"b","revisionId":"1"},"meta":{"recordTypeId":"permit"}});
        let register = Register(saved.clone());
        assert!(!disposition.current(&register, &saved).await);
        disposition.read.input["recordId"] = json!("b");
        assert!(disposition.current(&register, &saved).await);
    }
}
