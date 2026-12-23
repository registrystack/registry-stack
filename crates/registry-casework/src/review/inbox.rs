// SPDX-License-Identifier: Apache-2.0
//! Bounded, invocation-local source observations and set-based inbox hydration.
use super::*;
use futures::{stream, FutureExt, StreamExt};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// How many cases one source call carries and how many calls run at once.
#[derive(Clone, Copy)]
pub(super) struct ReadGroups {
    pub(super) cases: usize,
    pub(super) at_once: usize,
    pub(super) with_status: bool,
}

#[derive(Default)]
pub(super) struct InboxObservations {
    /// The provider of each source for this page and this caller only.
    providers: BTreeMap<String, Arc<dyn ReviewContextProvider>>,
    human: BTreeMap<Uuid, Result<HumanDisplayObservation, ReviewContextError>>,
    status: BTreeMap<Uuid, Result<ServiceStatusObservation, ReviewContextError>>,
    /// Source-backed reviews whose source can no longer be read under the
    /// policy they were accepted with.
    unreadable: BTreeSet<Uuid>,
    reads: usize,
    asked_a_source: bool,
}

#[derive(Clone, Copy)]
pub(super) struct InboxDisplayCredential<'a> {
    token: &'a str,
    delegated: Option<&'a DelegatedCredentialContext>,
}

impl<'a> InboxDisplayCredential<'a> {
    pub(super) fn new(token: &'a str, delegated: Option<&'a DelegatedCredentialContext>) -> Self {
        Self { token, delegated }
    }

    pub(super) fn is_delegated(self) -> bool {
        self.delegated.is_some()
    }

    pub(super) fn is_empty(self) -> bool {
        self.token.trim().is_empty()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct InboxRefusalSummary {
    concealed: bool,
    denied: bool,
    binding_moved: bool,
    contract_changed: bool,
}

impl InboxRefusalSummary {
    fn observe(&mut self, error: ReviewContextError) {
        match error {
            ReviewContextError::Concealed => self.concealed = true,
            ReviewContextError::Denied => self.denied = true,
            ReviewContextError::BindingMoved => self.binding_moved = true,
            ReviewContextError::ContractChanged => self.contract_changed = true,
            ReviewContextError::Unavailable
            | ReviewContextError::SourceAuthorizationExpired
            | ReviewContextError::Unsupported
            | ReviewContextError::VersionMismatch
            | ReviewContextError::VersionUnavailable
            | ReviewContextError::Invalid => {}
        }
    }

    fn has_actionable_refusal(self) -> bool {
        self.denied || self.contract_changed
    }

    fn has_refusal(self) -> bool {
        self.concealed || self.denied || self.binding_moved || self.contract_changed
    }
}

impl InboxObservations {
    /// Start a round that may make the configured number of source reads.
    /// Without rounds that number holds for the whole page.
    pub(super) fn begin_round(&mut self) {
        self.reads = 0;
    }

    /// Whether this page has asked a source for anything, answered or not.
    pub(super) fn asked_a_source(&self) -> bool {
        self.asked_a_source
    }

    pub(super) fn log_refusal_summary(&self, source_profile_required: bool) {
        let mut summary = InboxRefusalSummary::default();
        for error in self
            .human
            .values()
            .filter_map(|observation| observation.as_ref().err())
        {
            summary.observe(*error);
        }
        if !summary.has_refusal() && !source_profile_required {
            return;
        }
        if summary.has_actionable_refusal() || source_profile_required {
            tracing::warn!(
                source_concealed = summary.concealed,
                source_denied = summary.denied,
                source_binding_moved = summary.binding_moved,
                source_contract_changed = summary.contract_changed,
                source_profile_required,
                "Casework review inbox omitted current-source work after an explicit provider or configuration refusal"
            );
        } else {
            tracing::info!(
                source_concealed = summary.concealed,
                source_denied = summary.denied,
                source_binding_moved = summary.binding_moved,
                source_contract_changed = summary.contract_changed,
                source_profile_required,
                "Casework review inbox omitted current-source work during expected concealment or source authorization filtering"
            );
        }
    }

    /// Whether the source has not said yet if it shows this request. A request
    /// whose source can no longer be read gets no answer, so none is awaited.
    pub(super) fn unanswered(&self, record: &ReviewRequestRecord) -> bool {
        !record.submitted
            && !self.unreadable.contains(&record.request_id)
            && matches!(
                self.human.get(&record.request_id),
                None | Some(Err(ReviewContextError::Unavailable))
            )
    }

    /// Read the requests of `order` that this page has not read yet, first
    /// ones first. When the deadline ends the read, the groups before the
    /// first unfinished one stay available.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn prepare(
        &mut self,
        service: &CaseworkService,
        records: &BTreeMap<Uuid, ReviewRequestRecord>,
        order: &[Uuid],
        profile: Option<&str>,
        credential: InboxDisplayCredential<'_>,
        deadline: tokio::time::Instant,
        read_groups: ReadGroups,
    ) -> Result<(), ReviewRuntimeError> {
        // Groups keep the order of their first case. A provider fills its last
        // group before it starts another.
        let mut groups: Vec<(String, Vec<(Uuid, ReviewContextIdentity)>)> = Vec::new();
        for id in order {
            let record = records.get(id).ok_or(ReviewRuntimeError::Corrupt)?;
            if self.human.contains_key(id) {
                continue;
            }
            if let Some((provider, contract)) = service.readable_source(record) {
                if profile.is_none()
                    && (credential.delegated.is_some()
                        || service.session_source_profile(provider).is_none())
                {
                    continue;
                }
                let entry = (
                    *id,
                    ReviewContextIdentity {
                        subject: record.subject.clone(),
                        contract: contract.clone(),
                    },
                );
                match groups
                    .iter_mut()
                    .rev()
                    .find(|(group_provider, _)| group_provider == provider)
                {
                    Some((_, entries)) if entries.len() < read_groups.cases => entries.push(entry),
                    _ => groups.push((provider.to_owned(), vec![entry])),
                }
            } else if !record.submitted {
                self.unreadable.insert(*id);
            }
        }
        let needed: usize = groups.iter().map(|(_, entries)| entries.len()).sum();
        if credential.delegated.is_none()
            && !service.source_admitted
            && credential.token.trim().is_empty()
            && groups
                .iter()
                .any(|(provider, _)| service.session_source_profile(provider).is_none())
        {
            return Err(ReviewRuntimeError::SourceAuthorizationRequired);
        }
        self.reads += needed;
        self.asked_a_source |= needed > 0;
        if self.reads > service.project.inbox.maximum_source_reads {
            return Err(ReviewRuntimeError::QueryTooBroad);
        }
        let mut batches = Vec::new();
        for (provider_id, entries) in groups {
            let session_profile = if credential.delegated.is_none() {
                service.session_source_profile(&provider_id)
            } else {
                None
            };
            let provider = match self.providers.get(&provider_id) {
                Some(provider) => Arc::clone(provider),
                None => {
                    let provider = if session_profile.is_some() {
                        tokio::time::timeout_at(
                            deadline,
                            service.resolve_human_source_provider(&provider_id, credential.token),
                        )
                        .await
                        .map_err(|_| ReviewRuntimeError::SourceUnavailable)??
                    } else {
                        service
                            .providers
                            .get(&provider_id)
                            .cloned()
                            .ok_or(ReviewRuntimeError::SourceUnavailable)?
                    };
                    let provider = Arc::clone(&provider).for_display_page().unwrap_or(provider);
                    self.providers.insert(provider_id, Arc::clone(&provider));
                    provider
                }
            };
            let profile = session_profile
                .or(profile)
                .ok_or(ReviewRuntimeError::SourceProfileRequired)?;
            batches.push((provider, profile, entries));
        }
        let mut jobs = Vec::new();
        for (provider, profile, entries) in batches {
            jobs.push(
                async move {
                    let identities = entries
                        .iter()
                        .map(|(_, identity)| identity.clone())
                        .collect::<Vec<_>>();
                    let observations = tokio::time::timeout_at(deadline, async {
                        match credential.delegated {
                            Some(context) => {
                                provider
                                    .delegated_display_batch(
                                        &identities,
                                        profile,
                                        EphemeralCredential::new(credential.token),
                                        context,
                                    )
                                    .await
                            }
                            None => {
                                provider
                                    .human_display_batch(
                                        &identities,
                                        profile,
                                        EphemeralCredential::new(credential.token),
                                    )
                                    .await
                            }
                        }
                    })
                    .await
                    .map_err(|_| ReviewRuntimeError::SourceUnavailable)?;
                    if observations.len() != entries.len() {
                        return Err(ReviewRuntimeError::SourceInvalid);
                    }
                    let mut results = Vec::with_capacity(entries.len());
                    for ((id, identity), observation) in entries.into_iter().zip(observations) {
                        let status = if read_groups.with_status && observation.is_ok() {
                            Some(
                                tokio::time::timeout_at(
                                    deadline,
                                    provider.service_status(&identity),
                                )
                                .await
                                .map_err(|_| ReviewRuntimeError::SourceUnavailable)?,
                            )
                        } else {
                            None
                        };
                        results.push((id, observation, status));
                    }
                    Ok(results)
                }
                .boxed(),
            );
        }
        let mut pending = stream::iter(jobs).buffered(read_groups.at_once);
        while let Some(results) = pending.next().await {
            for (id, observation, status) in results? {
                if let Some(status) = status {
                    self.status.insert(id, status);
                }
                // Inbox hydration retains only invocation-local display facts,
                // never the applicant answers used by a task-context read.
                let observation = observation.map(|mut view| {
                    view.answers.clear();
                    view
                });
                self.human.insert(id, observation);
            }
        }
        Ok(())
    }

    pub(super) fn complete(&self, record: &ReviewRequestRecord) -> bool {
        record.submitted
            || self.unreadable.contains(&record.request_id)
            || self
                .human
                .get(&record.request_id)
                .is_some_and(|observation| {
                    observation.is_err() || self.status.contains_key(&record.request_id)
                })
    }

    pub(super) fn display(
        &self,
        record: &ReviewRequestRecord,
        profile: Option<&str>,
        reviewable: bool,
        with_status: bool,
    ) -> Result<Option<String>, ReviewRuntimeError> {
        if record.submitted {
            return Ok(Some(record.requester_reference.clone()));
        }
        // Nothing can be shown from a source the review can no longer read.
        // Leaving it out keeps every other review listed.
        if self.unreadable.contains(&record.request_id) {
            return Err(ReviewRuntimeError::SourceConcealed);
        }
        let policy = record.policy.closure()?;
        let ReviewContextPolicy::CurrentSource { contract, .. } = &policy.context else {
            return Err(ReviewRuntimeError::Corrupt);
        };
        profile.ok_or(ReviewRuntimeError::SourceProfileRequired)?;
        let identity = ReviewContextIdentity {
            subject: record.subject.clone(),
            contract: contract.clone(),
        };
        let view = self
            .human
            .get(&record.request_id)
            .ok_or(ReviewRuntimeError::Corrupt)?
            .as_ref()
            .map_err(|error| map_review_source_error(*error))?;
        if view.identity != identity || (reviewable && !view.reviewable) {
            return Err(ReviewRuntimeError::NotFound);
        }
        policy
            .validate_display(&serde_json::to_value(&view.fields)?)
            .map_err(|error| invalid_provider_display(policy, error))?;
        if view
            .display_reference
            .as_ref()
            .is_some_and(|value| value.len() > 256 || value.chars().any(char::is_control))
        {
            return Err(ReviewRuntimeError::SourceInvalid);
        }
        if with_status {
            let status = self
                .status
                .get(&record.request_id)
                .ok_or(ReviewRuntimeError::Corrupt)?
                .as_ref()
                .map_err(|error| map_review_source_error(*error))?;
            if status.identity != identity || (reviewable && !status.reviewable) {
                return Err(ReviewRuntimeError::NotFound);
            }
        }
        Ok(view.display_reference.clone())
    }

    /// Read only the office count attested by the provider, after `display`
    /// has admitted the record.
    pub(super) fn unread_messages(&self, record: &ReviewRequestRecord) -> Option<u32> {
        self.human
            .get(&record.request_id)?
            .as_ref()
            .ok()?
            .office_unread_messages
            .map(std::num::NonZeroU32::get)
    }
}

impl PostgresStore {
    pub(super) async fn inbox_records(
        &self,
        tasks: &[ReviewTask],
    ) -> Result<BTreeMap<Uuid, ReviewRequestRecord>, ReviewRuntimeError> {
        let ids = tasks
            .iter()
            .map(|task| task.request_id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let client = self.client().await?;
        client
            .query(&request_query("request_id=ANY($1)"), &[&ids])
            .await?
            .iter()
            .map(|row| request_from_row(row).map(|record| (record.request_id, record)))
            .collect()
    }
}

impl PostgresStore {
    pub(super) async fn inbox_current_tasks(
        &self,
        actor: &ActorContext,
        task_ids: &[Uuid],
        active_only: bool,
        supervisory: bool,
    ) -> Result<BTreeMap<Uuid, ReviewTask>, ReviewRuntimeError> {
        let membership = match actor.role {
            CaseworkActsAs::Staff => "staff",
            CaseworkActsAs::Supervisor => "supervisor",
            CaseworkActsAs::Administrator
            | CaseworkActsAs::Requester
            | CaseworkActsAs::Operator
            | CaseworkActsAs::Recovery => {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
            }
        };
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT DISTINCT t.task_id,t.request_id,t.stage_index,t.stage_id,t.queue_id,t.state,
                        t.holder_issuer,t.holder_subject,t.revision,r.policy_snapshot,
                        r.lifecycle,r.result_available_until,r.result_erased_at,
                        d.decision,d.outcome,d.decided_at,
                        r.subject_source,r.subject_type,r.subject_id,r.subject_version,r.subject_digest,r.requester_reference,r.title,r.first_submitted_at,r.created_at AS received_at,t.deadline_at,t.created_at,t.staffing_diagnostic,t.ask_marker
                 FROM casework_review_tasks t
                 JOIN casework_review_requests r ON r.request_id=t.request_id
                 JOIN casework_queue_service q ON q.queue_id=t.queue_id
                 JOIN casework_memberships m ON m.team_id=q.team_id
                 LEFT JOIN casework_review_decisions d ON d.task_id=t.task_id
                     AND d.actor_issuer=$2 AND d.actor_subject=$3
                 WHERE t.task_id=ANY($1) AND m.issuer=$2 AND m.subject=$3 AND m.membership_kind=$4
                   AND (NOT $5 OR (r.lifecycle='reviewing'
                       AND t.stage_index=r.active_stage_index
                       AND t.state IN ('open','claimed')))",
                &[
                    &task_ids,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership,
                    &active_only,
                ],
            )
            .await?;
        let mut tasks = BTreeMap::new();
        for row in rows {
            if row.get::<_, String>(10) != "reviewing"
                && (row.get::<_, Option<DateTime<Utc>>>(12).is_some()
                    || row
                        .get::<_, Option<DateTime<Utc>>>(11)
                        .is_none_or(|available_until| available_until <= Utc::now()))
            {
                continue;
            }
            let policy = PolicyDocument::new(row.get(9));
            let stage_index =
                u16::try_from(row.get::<_, i32>(2)).map_err(|_| ReviewRuntimeError::Corrupt)?;
            if !supervisory
                && !policy
                    .deciding_profiles(stage_index)
                    .contains(&actor.profile_id)
            {
                continue;
            }
            let mut task = reviewer_task_from_row(&row, &policy, &actor.principal)?;
            // Only the caller's own decision is compared, so the read confirms a
            // lost decide response without naming any other reviewer.
            if !active_only && !supervisory && task.state == ReviewTaskState::Decided {
                let decision = row.get::<_, Option<String>>(13);
                task.decided_by_caller = Some(decision.is_some());
                if let Some(decision) = decision {
                    task.decision_receipt = Some(review_decision_receipt(
                        &policy,
                        &decision,
                        row.get(14),
                        row.get::<_, Option<DateTime<Utc>>>(15)
                            .ok_or(ReviewRuntimeError::Corrupt)?,
                    )?);
                }
            }
            tasks.insert(task.task_id, task);
        }
        let shortfalls =
            review_task_staffing_shortfalls(&client, &self.current_configuration()?, task_ids)
                .await?;
        for task in tasks.values_mut() {
            current_staffing_diagnostic(
                task,
                shortfalls.get(&task.task_id).copied().unwrap_or(false),
            );
        }
        Ok(tasks)
    }
}

impl PostgresStore {
    pub(super) async fn staffing_candidates(
        &self,
        actor: &ActorContext,
        query: &ReviewStaffingQuery,
        after: &Option<Value>,
        limit: usize,
    ) -> Result<ReviewTaskPage, ReviewRuntimeError> {
        let queue = query.queue.as_deref();
        let view = ReviewTaskListView::Reviewer(query.ownership);
        let subject_binding = query.subject().map_err(|_| ReviewRuntimeError::Invalid)?;
        let subject = subject_binding.as_ref();
        let membership = match actor.role {
            CaseworkActsAs::Staff => "staff",
            CaseworkActsAs::Supervisor => "supervisor",
            CaseworkActsAs::Administrator
            | CaseworkActsAs::Requester
            | CaseworkActsAs::Operator
            | CaseworkActsAs::Recovery => {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
            }
        };
        let supervisory = view.is_supervisory();
        let ownership = match view.ownership() {
            None => None,
            Some(ReviewTaskOwnership::AssignedToMe) => Some("assigned-to-me"),
            Some(ReviewTaskOwnership::Unclaimed) => Some("unclaimed"),
        };
        let order = match query.sort {
            ReviewTaskSort::Due => {
                "COALESCE(t.deadline_at,'infinity'::timestamptz),t.waiting_since,t.task_id"
            }
            ReviewTaskSort::Subject => {
                "r.subject_source COLLATE \"C\",r.subject_type COLLATE \"C\",r.subject_id COLLATE \"C\",r.subject_version COLLATE \"C\",r.subject_digest COLLATE \"C\",t.waiting_since,t.task_id"
            }
            ReviewTaskSort::Reference => return Err(ReviewRuntimeError::Invalid),
        };
        let boundary = match query.sort {
            ReviewTaskSort::Due => {
                "(COALESCE(t.deadline_at,'infinity'::timestamptz),t.waiting_since,t.task_id) > (COALESCE(($5->>'deadlineAt')::timestamptz,'infinity'::timestamptz),($5->>'waitingSince')::timestamptz,($5->>'taskId')::uuid)"
            }
            ReviewTaskSort::Subject => {
                "(r.subject_source COLLATE \"C\",r.subject_type COLLATE \"C\",r.subject_id COLLATE \"C\",r.subject_version COLLATE \"C\",r.subject_digest COLLATE \"C\",t.waiting_since,t.task_id) > ($5->>'source',$5->>'type',$5->>'id',$5->>'version',$5->>'digest',($5->>'waitingSince')::timestamptz,($5->>'taskId')::uuid)"
            }
            ReviewTaskSort::Reference => return Err(ReviewRuntimeError::Invalid),
        };
        let client = self.client().await?;
        let rows = client
            .query(
                &format!("SELECT t.task_id,t.request_id,t.stage_index,t.stage_id,t.queue_id,t.state,
                        t.holder_issuer,t.holder_subject,t.revision,r.policy_snapshot,
                        r.subject_source,r.subject_type,r.subject_id,r.subject_version,r.subject_digest,r.requester_reference,r.title,r.first_submitted_at,r.created_at AS received_at,t.deadline_at,t.created_at,t.staffing_diagnostic,t.ask_marker
                 FROM casework_review_tasks t
                 JOIN casework_review_requests r ON r.request_id=t.request_id
                 WHERE NOT $6 AND r.result_erased_at IS NULL
                   AND (r.lifecycle='reviewing' OR r.result_available_until>now())
                   AND ($9 OR (r.lifecycle='reviewing' AND t.stage_index=r.active_stage_index
                               AND t.state IN ('open','claimed')))
                   AND EXISTS(SELECT 1 FROM casework_queue_service q JOIN casework_memberships m ON m.team_id=q.team_id WHERE q.queue_id=t.queue_id AND m.issuer=$1 AND m.subject=$2 AND m.membership_kind=$3)
                   AND ($4::text IS NULL OR t.queue_id=$4)
                   AND ($5::jsonb IS NULL OR {boundary})
                   AND ($9 OR ((r.policy_snapshot->'stages'->t.stage_index->'decidingProfiles') ? $8))
                   AND ($10::text IS NULL
                        OR ($10='unclaimed' AND t.state='open')
                        OR ($10='assigned-to-me' AND t.state='claimed'
                            AND t.holder_issuer=$1 AND t.holder_subject=$2))
                   AND ($11::uuid IS NULL OR t.request_id=$11)
                   AND ($12::text IS NULL OR (r.subject_source=$12 AND r.subject_type=$13
                        AND r.subject_id=$14 AND r.subject_version=$15 AND r.subject_digest=$16))
                   AND ($17::text IS NULL OR t.ask_marker=$17)
                 ORDER BY {order} LIMIT $7"),
                &[
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership,
                    &queue,
                    &after,
                    &false,
                    &i64::try_from(limit + 1).map_err(|_| ReviewRuntimeError::Invalid)?,
                    &actor.profile_id,
                    &supervisory,
                    &ownership,
                    &view.request_id(),
                    &subject.map(|s|s.source.as_str()),
                    &subject.map(|s|s.subject_type.as_str()),
                    &subject.map(|s|s.id.as_str()),
                    &subject.map(|s|s.version.as_str()),
                    &subject.map(|s|s.digest.as_str()),
                    &query.marker.map(ReviewTaskMarker::as_str),
                ],
            )
            .await?;
        let mut items = rows
            .into_iter()
            .map(|row| {
                let policy = PolicyDocument::new(row.get(9));
                reviewer_task_from_row(&row, &policy, &actor.principal)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = (items.len() > limit).then(|| items[limit - 1].task_id);
        items.truncate(limit);
        Ok(ReviewTaskPage {
            items,
            next_cursor,
            status: PageStatus::Complete,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbox_refusal_summary_separates_routine_concealment_from_actionable_refusals() {
        let mut summary = InboxRefusalSummary::default();
        summary.observe(ReviewContextError::Concealed);
        summary.observe(ReviewContextError::BindingMoved);
        assert!(!summary.has_actionable_refusal());
        assert!(summary.concealed);
        assert!(summary.binding_moved);

        summary.observe(ReviewContextError::Denied);
        summary.observe(ReviewContextError::ContractChanged);
        assert!(summary.has_actionable_refusal());
        assert!(summary.denied);
        assert!(summary.contract_changed);

        let before = summary;
        for error in [
            ReviewContextError::Unavailable,
            ReviewContextError::Unsupported,
            ReviewContextError::VersionMismatch,
            ReviewContextError::VersionUnavailable,
            ReviewContextError::Invalid,
        ] {
            summary.observe(error);
        }
        assert_eq!(
            summary, before,
            "page-level failures have their own diagnostics"
        );
    }
}
