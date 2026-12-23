// SPDX-License-Identifier: Apache-2.0
//! The reviewer's work list in due or subject order.
//!
//! A page reads candidates in rounds until it is full, the order ends or the
//! page time runs out. A case that the caller may not see is passed over and
//! replaced, so the page looks as it would without that case. A full page is
//! followed by another one only when a further case can be shown, so the walk
//! does not end in an empty page. The next task has no following page, so it
//! ends at the first case it can show.
//!
//! When the time runs out, the page ends before the first case the source did
//! not answer for, so no case is missing from the middle. The page says that
//! it is short and its cursor goes on from there.
use super::inbox::{InboxDisplayCredential, InboxObservations, ReadGroups};
use super::staffing::READ_AHEAD;
use super::*;

/// Cases in one source call. The call returns only when all of them are read,
/// so a small group is what a slow source can finish inside the page time. A
/// page that ran out of time also holds a multiple of this many cases where it
/// can, so its length does not state how many cases it passed over.
const CASES_PER_GROUP: usize = 5;
/// Groups one page reads at once. Each takes a source connection, and many
/// reviewers may open their lists together.
const GROUPS_AT_ONCE: usize = 2;
/// Candidates in the round after one that found nothing to show.
const SEARCH_ROUND: usize = CASES_PER_GROUP * GROUPS_AT_ONCE;

impl CaseworkService {
    /// Read one page. `cursor_digest` binds its cursors. Without one the
    /// caller asks for the next task: the page looks for no further case, and
    /// passes over blocked reviews, which nobody can claim.
    pub(super) async fn work_list_page(
        &self,
        actor: &ActorContext,
        source_profile: Option<&str>,
        credential: InboxDisplayCredential<'_>,
        query: &ReviewStaffingQuery,
        cursor_digest: Option<&str>,
    ) -> Result<ReviewTaskPage, ReviewRuntimeError> {
        let inbox = &self.project.inbox;
        let until =
            tokio::time::Instant::now() + Duration::from_millis(inbox.page_deadline_milliseconds);
        let limit = query.limit.unwrap_or(inbox.default_page_size).min(100);
        let wanted = limit + usize::from(cursor_digest.is_some());
        // The cursor is a place in the order and not a claim about the case
        // that stood there. Every case after it passes its own current checks.
        let mut position = match query.cursor.zip(cursor_digest) {
            Some((cursor, digest)) => {
                Some(self.store.work_list_position(actor, digest, cursor).await?)
            }
            None => None,
        };
        let profile_for = |record: &ReviewRequestRecord| {
            self.review_display_profile(record, source_profile, credential.is_delegated())
                .map(str::to_owned)
        };
        let mut observations = InboxObservations::default();
        let mut items: Vec<ReviewTask> = Vec::new();
        let mut places = Vec::new();
        let mut skipped_without_source_profile = false;
        let mut read_ahead = false;
        let mut stopped_early = false;
        let mut round = wanted;
        'page: while items.len() < wanted {
            if tokio::time::Instant::now() >= until {
                stopped_early = true;
                break;
            }
            round = round.min(inbox.maximum_source_reads);
            let page = self
                .store
                .staffing_candidates(
                    actor,
                    query,
                    &position,
                    if read_ahead { READ_AHEAD } else { round },
                )
                .await?;
            let records = self.store.inbox_records(&page.items).await?;
            let reads = self.reviews_to_read(page, &records, round, cursor_digest.is_none())?;
            read_ahead |= reads.passed_over;
            observations.begin_round();
            match observations
                .prepare(
                    self,
                    &records,
                    &reads.requests,
                    source_profile,
                    credential,
                    until,
                    ReadGroups {
                        cases: CASES_PER_GROUP,
                        at_once: GROUPS_AT_ONCE.min(inbox.maximum_concurrent_source_reads),
                        with_status: false,
                    },
                )
                .await
            {
                // The groups that answered are still good. The others stay
                // unanswered and end the page below.
                Ok(()) | Err(ReviewRuntimeError::SourceUnavailable) => {}
                Err(error) => return Err(error),
            }
            let ids = reads
                .tasks
                .iter()
                .map(|task| task.task_id)
                .collect::<Vec<_>>();
            let mut current = self
                .store
                .inbox_current_tasks(actor, &ids, true, false)
                .await?;
            let shown_before = items.len();
            for task in reads.tasks {
                let record = records
                    .get(&task.request_id)
                    .ok_or(ReviewRuntimeError::Corrupt)?;
                let profile = profile_for(record);
                if profile.is_some() && observations.unanswered(record) {
                    stopped_early = true;
                    break 'page;
                }
                let place = staffing_position(&task);
                position = Some(place.clone());
                let display_reference =
                    match observations.display(record, profile.as_deref(), true, false) {
                        Ok(reference) => reference,
                        Err(ReviewRuntimeError::SourceProfileRequired) => {
                            skipped_without_source_profile = true;
                            continue;
                        }
                        Err(
                            ReviewRuntimeError::Forbidden(_)
                            | ReviewRuntimeError::NotFound
                            | ReviewRuntimeError::SourceConcealed,
                        ) => continue,
                        // The page is full. The case after it answers for
                        // itself on the next page.
                        Err(_) if items.len() == limit => {
                            stopped_early = true;
                            break 'page;
                        }
                        Err(error) => return Err(error),
                    };
                let Some(mut row) = current.remove(&task.task_id) else {
                    continue;
                };
                // The case may have changed during the read. It is shown as it is
                // now while it still belongs to this list.
                if row.queue != task.queue
                    || query
                        .marker
                        .is_some_and(|marker| row.marker != Some(marker))
                    || !review_task_matches_ownership(&row, actor, query.ownership)
                {
                    continue;
                }
                row.display_reference = display_reference;
                row.unread_messages = observations.unread_messages(record);
                items.push(row);
                places.push(place);
                if items.len() == wanted {
                    break 'page;
                }
            }
            if !reads.more {
                break;
            }
            position = reads.reached.as_ref().map(staffing_position);
            round = if items.len() == shown_before {
                SEARCH_ROUND
            } else {
                wanted - items.len()
            };
        }
        observations.log_refusal_summary(skipped_without_source_profile);
        if items.is_empty() && skipped_without_source_profile {
            return Err(self.missing_source_profile(credential));
        }
        let mut status = PageStatus::Complete;
        if items.len() > limit || (stopped_early && items.len() == limit) {
            items.truncate(limit);
            position = places.get(limit - 1).cloned();
        } else if stopped_early {
            if items.is_empty() {
                if read_ahead && !observations.asked_a_source() {
                    // The time went to reviews passed over without a source
                    // read, which a narrower query leaves out.
                    return Err(ReviewRuntimeError::QueryTooBroad);
                }
                // The same answer whether the source was silent or the time
                // went to cases the caller may not see. An empty page with a
                // cursor would tell the caller which.
                return Err(ReviewRuntimeError::SourceUnavailable);
            }
            status = PageStatus::BudgetExhausted;
            tracing::info!(
                "Casework work list page ended early at its page deadline or an unavailable source"
            );
            let whole_groups = items.len() - items.len() % CASES_PER_GROUP;
            if whole_groups > 0 && whole_groups < items.len() {
                items.truncate(whole_groups);
                position = places.get(whole_groups - 1).cloned();
            }
        } else {
            position = None;
        }
        let next_cursor = match position.zip(cursor_digest) {
            Some((place, digest)) => Some(
                self.store
                    .issue_work_list_cursor(actor, digest, &place)
                    .await?,
            ),
            None => None,
        };
        Ok(ReviewTaskPage {
            items,
            next_cursor,
            status,
        })
    }
}

impl PostgresStore {
    async fn work_list_position(
        &self,
        actor: &ActorContext,
        context_digest: &str,
        cursor: Uuid,
    ) -> Result<Value, ReviewRuntimeError> {
        let client = self.client().await?;
        client
            .query_opt(
                "SELECT position_key FROM casework_review_staffing_cursors
                 WHERE cursor_id=$1 AND issuer=$2 AND subject=$3 AND profile_id=$4
                 AND context_digest=$5 AND position_key ? 'waitingSince' AND expires_at>now()",
                &[
                    &cursor,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &actor.profile_id,
                    &context_digest,
                ],
            )
            .await?
            .map(|row| row.get(0))
            .ok_or(ReviewRuntimeError::ResultExpired)
    }

    /// Store a place in the order under a random identifier. The caller gets
    /// the identifier only, never the place.
    async fn issue_work_list_cursor(
        &self,
        actor: &ActorContext,
        context_digest: &str,
        place: &Value,
    ) -> Result<Uuid, ReviewRuntimeError> {
        let cursor = Uuid::new_v4();
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO casework_review_staffing_cursors
                 (cursor_id,issuer,subject,profile_id,context_digest,snapshot_digest,position,position_key,expires_at)
                 VALUES($1,$2,$3,$4,$5,'',0,$6,now()+interval '15 minutes')",
                &[
                    &cursor,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &actor.profile_id,
                    &context_digest,
                    &place,
                ],
            )
            .await?;
        Ok(cursor)
    }
}

fn staffing_position(task: &ReviewTask) -> Value {
    json!({"deadlineAt": task.deadline_at, "waitingSince": task.waiting_since(), "taskId": task.task_id,
        "source": task.subject.source, "type": task.subject.subject_type, "id": task.subject.id,
        "version": task.subject.version, "digest": task.subject.digest.as_str()})
}
