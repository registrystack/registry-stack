// SPDX-License-Identifier: Apache-2.0
//! The reviewer's work list at the default limits, walked as a caller walks it.
use super::*;
use futures::{stream, StreamExt};
use std::time::Duration;

/// `count` open cases named in due order, at the default inbox limits.
async fn desk(count: usize) -> Fixture {
    desk_with(count, project_value(true, false)).await
}

async fn desk_with(count: usize, project: Value) -> Fixture {
    let f = Fixture::new(project).await;
    stream::iter(0..count)
        .map(|index| {
            let f = &f;
            async move { f.create(&case(index)).await }
        })
        .buffer_unordered(8)
        .collect::<Vec<_>>()
        .await;
    f.db.execute(
        "UPDATE casework_review_tasks t
         SET deadline_at=TIMESTAMPTZ '2030-01-01 00:00:00Z'
             +(substr(r.subject_id,6)::int * interval '1 minute')
         FROM casework_review_requests r WHERE r.request_id=t.request_id",
        &[],
    )
    .await
    .unwrap();
    f
}

fn case(index: usize) -> String {
    format!("case-{index:03}")
}

fn hide(f: &Fixture, cases: impl IntoIterator<Item = usize>) {
    f.state
        .hidden
        .lock()
        .unwrap()
        .extend(cases.into_iter().map(case));
}

async fn read_as(
    service: &CaseworkService,
    who: &str,
    query: ReviewStaffingQuery,
) -> Result<ReviewTaskPage, ReviewRuntimeError> {
    service
        .review_staffing_tasks(
            &actor(who, CaseworkActsAs::Staff),
            Some("source-staff"),
            "human-source-token",
            query,
        )
        .await
}

fn from(sort: ReviewTaskSort, cursor: Option<Uuid>) -> ReviewStaffingQuery {
    ReviewStaffingQuery {
        sort,
        cursor,
        ..Default::default()
    }
}

fn names(page: &ReviewTaskPage) -> Vec<String> {
    page.items
        .iter()
        .map(|task| task.subject.id.clone())
        .collect()
}

/// Follow every cursor to the end and return the pages.
async fn walk(service: &CaseworkService, sort: ReviewTaskSort) -> Vec<ReviewTaskPage> {
    let mut pages = Vec::new();
    let mut cursor = None;
    loop {
        let page = read_as(service, "a", from(sort, cursor))
            .await
            .unwrap_or_else(|error| panic!("page {} refused: {error:?}", pages.len() + 1));
        cursor = page.next_cursor;
        pages.push(page);
        if cursor.is_none() {
            return pages;
        }
        assert!(pages.len() < 100, "the walk must reach the end");
    }
}

fn walked(pages: &[ReviewTaskPage]) -> Vec<String> {
    pages.iter().flat_map(names).collect()
}

/// What a caller can compare between two lists: rows, status and a next page.
fn shape(pages: &[ReviewTaskPage]) -> Vec<(usize, PageStatus, bool)> {
    pages
        .iter()
        .map(|page| (page.items.len(), page.status, page.next_cursor.is_some()))
        .collect()
}

/// The pages of an officer who sees all of `count` cases, at 25 a page.
fn open_shape(count: usize) -> Vec<(usize, PageStatus, bool)> {
    let pages = count.div_ceil(25).max(1);
    (1..=pages)
        .map(|page| {
            let rows = if page < pages {
                25
            } else {
                count - 25 * (pages - 1)
            };
            (rows, PageStatus::Complete, page < pages)
        })
        .collect()
}

#[tokio::test]
async fn hidden_cases_never_stop_a_full_work_list_or_show_in_its_pages() {
    let f = desk(40).await;
    for hidden in [
        BTreeSet::new(),
        BTreeSet::from([7]),
        (0..28).collect(),
        (1..40).step_by(3).collect(),
        (25..40).collect(),
        (1..40).collect(),
    ] {
        *f.state.hidden.lock().unwrap() = hidden.iter().copied().map(case).collect();
        for sort in [ReviewTaskSort::Due, ReviewTaskSort::Subject] {
            let pages = walk(&f.service, sort).await;
            let visible = (0..40).filter(|index| !hidden.contains(index)).map(case);
            assert_eq!(walked(&pages), visible.collect::<Vec<_>>());
            let wire = serde_json::to_string(&pages).unwrap();
            assert!(hidden.iter().all(|index| !wire.contains(&case(*index))));
            assert_eq!(
                shape(&pages),
                open_shape(40 - hidden.len()),
                "the pages are those of an officer from whom nothing is hidden"
            );
        }
    }
}

#[tokio::test]
async fn an_officer_who_may_see_no_case_gets_the_answers_of_an_empty_desk() {
    let hidden = desk(40).await;
    hide(&hidden, 0..40);
    let empty = desk(0).await;
    for f in [&hidden, &empty] {
        for sort in [ReviewTaskSort::Due, ReviewTaskSort::Subject] {
            for limit in [None, Some(1), Some(25), Some(100)] {
                let query = ReviewStaffingQuery {
                    limit,
                    ..from(sort, None)
                };
                let page = read_as(&f.service, "a", query).await.unwrap();
                assert_eq!(
                    serde_json::to_value(&page).unwrap(),
                    json!({"items": [], "status": "complete"})
                );
            }
        }
        assert!(next_task(&f.service).await.unwrap().is_none());
    }
}

async fn next_task(service: &CaseworkService) -> Result<Option<ReviewTask>, ReviewRuntimeError> {
    service
        .next_review_task(
            &actor("a", CaseworkActsAs::Staff),
            Some("source-staff"),
            "human-source-token",
            ReviewStaffingQuery::default(),
        )
        .await
}

#[tokio::test]
async fn the_next_task_is_the_first_case_the_officer_may_see() {
    let f = desk(30).await;
    for first in [0, 3, 28] {
        hide(&f, 0..first);
        let next = next_task(&f.service).await.unwrap().expect("a task");
        assert_eq!(next.subject.id, case(first));
    }
}

#[tokio::test]
async fn the_next_task_stops_at_the_first_case_it_can_show() {
    let f = desk(40).await;
    hide(&f, 1..40);
    f.state.human_reads.store(0, Ordering::SeqCst);
    let next = next_task(&f.service).await.unwrap().expect("a task");
    assert_eq!(next.subject.id, case(0));
    assert_eq!(f.state.human_reads.load(Ordering::SeqCst), 1);

    hide(&f, [0]);
    f.state.hidden.lock().unwrap().remove(&case(4));
    f.state.human_reads.store(0, Ordering::SeqCst);
    let next = next_task(&f.service).await.unwrap().expect("a task");
    assert_eq!(next.subject.id, case(4));
    assert_eq!(
        f.state.human_reads.load(Ordering::SeqCst),
        11,
        "the first case, then one round of two groups"
    );
}

#[tokio::test]
async fn a_read_limit_of_one_hundred_lists_up_to_one_hundred_cases_past_hidden_ones() {
    let mut project = project_value(true, false);
    project["inbox"] = json!({"maximumSourceReads": 100});
    let f = desk_with(100, project).await;
    for hidden in [0..0, 7..8, 0..60, 0..100] {
        *f.state.hidden.lock().unwrap() = hidden.clone().map(case).collect();
        let pages = walk(&f.service, ReviewTaskSort::Due).await;
        let visible = (0..100).filter(|index| !hidden.contains(index)).map(case);
        assert_eq!(walked(&pages), visible.collect::<Vec<_>>(), "{hidden:?}");
    }
}

/// Reads cases one after another at a fixed pace, as a register does, on a
/// clock the test moves.
struct PacedProvider {
    inner: SubstituteProvider,
    pace: Duration,
    reading: Arc<AtomicUsize>,
    groups: Arc<Mutex<PacedGroups>>,
}

#[derive(Default)]
struct PacedGroups {
    largest: usize,
    open: usize,
    most_open: usize,
}

/// Counts one read until it ends or the page gives up on it.
struct Counted<F: Fn()>(F);
impl<F: Fn()> Drop for Counted<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

#[async_trait]
impl ReviewContextProvider for PacedProvider {
    fn provider_id(&self) -> &str {
        self.inner.provider_id()
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        self.inner.capabilities()
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        self.reading.fetch_add(1, Ordering::SeqCst);
        let _reading = Counted(|| {
            self.reading.fetch_sub(1, Ordering::SeqCst);
        });
        tokio::time::sleep(self.pace).await;
        self.inner.human_display(request).await
    }
    async fn human_display_batch(
        &self,
        identities: &[ReviewContextIdentity],
        source_profile_id: &str,
        credential: EphemeralCredential<'_>,
    ) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
        {
            let mut groups = self.groups.lock().unwrap();
            groups.largest = groups.largest.max(identities.len());
            groups.open += 1;
            groups.most_open = groups.most_open.max(groups.open);
        }
        let _open = Counted(|| self.groups.lock().unwrap().open -= 1);
        let credential = credential.expose();
        let mut results = Vec::new();
        for identity in identities {
            results.push(
                self.human_display(HumanDisplayRequest {
                    include_answers: false,
                    identity,
                    source_profile_id,
                    credential: EphemeralCredential::new(credential),
                })
                .await,
            );
        }
        results
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        self.inner.service_status(identity).await
    }
}

/// The work list of `f` over a register that takes `pace` for each case.
struct PacedDesk {
    service: CaseworkService,
    reading: Arc<AtomicUsize>,
    groups: Arc<Mutex<PacedGroups>>,
}

impl PacedDesk {
    fn new(f: &Fixture, pace: Duration) -> Self {
        let reading = Arc::new(AtomicUsize::new(0));
        let groups = Arc::new(Mutex::new(PacedGroups::default()));
        let provider = PacedProvider {
            inner: SubstituteProvider(Arc::clone(&f.state)),
            pace,
            reading: Arc::clone(&reading),
            groups: Arc::clone(&groups),
        };
        let service = CaseworkService::new(
            f.store.clone(),
            f.project.clone(),
            [Arc::new(provider) as Arc<dyn ReviewContextProvider>],
        )
        .unwrap();
        Self {
            service,
            reading,
            groups,
        }
    }

    /// Run `page` on a stopped clock that moves only while a case is being
    /// read, so the database and a busy machine cost the page no time.
    async fn timed<T>(&self, page: impl std::future::Future<Output = T>) -> T {
        tokio::time::pause();
        let mut page = std::pin::pin!(page);
        let result = loop {
            tokio::select! {
                biased;
                result = &mut page => break result,
                () = async {
                    tokio::task::yield_now().await;
                    if self.reading.load(Ordering::SeqCst) > 0 {
                        tokio::time::advance(Duration::from_millis(100)).await;
                    }
                } => {}
            }
        };
        tokio::time::resume();
        result
    }
}

async fn every_case_arrives_once_in_order(count: usize) {
    let f = desk(count).await;
    let expected = (0..count).map(case).collect::<Vec<_>>();
    for pace in [Duration::ZERO, Duration::from_millis(200)] {
        let paced = PacedDesk::new(&f, pace);
        for sort in [ReviewTaskSort::Due, ReviewTaskSort::Subject] {
            let pages = paced.timed(walk(&paced.service, sort)).await;
            assert_eq!(walked(&pages), expected, "{count} cases at {pace:?}");
            for page in &pages {
                assert!(!page.items.is_empty());
                assert_ne!(page.status, PageStatus::SourceUnavailable);
                assert!(page.status == PageStatus::Complete || page.next_cursor.is_some());
            }
        }
        let groups = paced.groups.lock().unwrap();
        assert!(groups.largest <= 5, "a group holds at most five cases");
        assert!(groups.most_open <= 2, "two groups are read at once");
        assert_eq!(groups.open, 0);
    }
}

#[tokio::test]
async fn five_cases_arrive_once_in_order_from_a_fast_and_a_slow_register() {
    every_case_arrives_once_in_order(5).await;
}

#[tokio::test]
async fn forty_cases_arrive_once_in_order_from_a_fast_and_a_slow_register() {
    every_case_arrives_once_in_order(40).await;
}

#[tokio::test]
async fn two_hundred_cases_arrive_once_in_order_from_a_fast_and_a_slow_register() {
    every_case_arrives_once_in_order(200).await;
}

#[tokio::test]
async fn a_slow_register_with_a_hidden_case_shows_no_count_of_it() {
    let f = desk(40).await;
    hide(&f, [7]);
    // Two groups end inside the page time and one of their cases is hidden.
    let paced = PacedDesk::new(&f, Duration::from_millis(300));
    let pages = paced.timed(walk(&paced.service, ReviewTaskSort::Due)).await;
    let expected = (0..40).filter(|index| *index != 7).map(case);
    assert_eq!(walked(&pages), expected.collect::<Vec<_>>());
    assert_eq!(pages[0].status, PageStatus::BudgetExhausted);
    for page in &pages[..pages.len() - 1] {
        assert_eq!(page.items.len() % 5, 0, "{:?}", shape(&pages));
    }
}

#[tokio::test]
async fn a_register_too_slow_for_one_group_is_an_error_and_never_an_empty_list() {
    // Five cases, so that a sort by reference stays within its read limit.
    let f = desk(5).await;
    let paced = PacedDesk::new(&f, Duration::from_secs(3));
    for sort in [
        ReviewTaskSort::Due,
        ReviewTaskSort::Subject,
        ReviewTaskSort::Reference,
    ] {
        let page = paced
            .timed(read_as(&paced.service, "a", from(sort, None)))
            .await;
        assert!(
            matches!(page, Err(ReviewRuntimeError::SourceUnavailable)),
            "{sort:?}: {page:?}"
        );
    }
    let next = paced.timed(next_task(&paced.service)).await;
    assert!(matches!(next, Err(ReviewRuntimeError::SourceUnavailable)));
}

/// A list that stops early and does not say so hides work from the officer.
#[tokio::test]
async fn a_page_that_ends_before_the_last_case_always_says_so() {
    let f = desk(40).await;
    let mut cut = 0;
    for pace in [0, 100, 200, 300] {
        let paced = PacedDesk::new(&f, Duration::from_millis(pace));
        for limit in [1, 7, 25, 100] {
            let mut seen = 0;
            let mut cursor = None;
            while seen < 40 {
                let query = ReviewStaffingQuery {
                    limit: Some(limit),
                    ..from(ReviewTaskSort::Due, cursor)
                };
                let page = paced
                    .timed(read_as(&paced.service, "a", query))
                    .await
                    .unwrap();
                seen += page.items.len();
                cursor = page.next_cursor;
                let place = format!("{seen} of 40, {limit} a page, {pace} ms a case");
                if seen == 40 {
                    assert_eq!(page.status, PageStatus::Complete, "{place}");
                    assert!(cursor.is_none(), "{place}");
                    continue;
                }
                assert!(cursor.is_some(), "{place}");
                // A full page did not end early. Its cursor says that more follow.
                let full = page.items.len() == limit;
                let status = if full {
                    PageStatus::Complete
                } else {
                    PageStatus::BudgetExhausted
                };
                assert_eq!(page.status, status, "{place}");
                cut += usize::from(!full);
            }
        }
    }
    assert!(cut > 0, "the deadline must end some of these pages");
}

#[tokio::test]
async fn a_register_that_stops_answering_leaves_the_cases_it_confirmed() {
    let f = desk(40).await;
    f.state.unavailable.store(true, Ordering::SeqCst);
    assert!(matches!(
        read_as(&f.service, "a", from(ReviewTaskSort::Due, None)).await,
        Err(ReviewRuntimeError::SourceUnavailable)
    ));
    f.state.unavailable.store(false, Ordering::SeqCst);
    f.state.unavailable_cases.lock().unwrap().insert(case(12));
    let page = read_as(&f.service, "a", from(ReviewTaskSort::Due, None))
        .await
        .unwrap();
    assert_eq!(names(&page), (0..10).map(case).collect::<Vec<_>>());
    assert_eq!(page.status, PageStatus::BudgetExhausted);
    let cursor = page.next_cursor.expect("the walk can go on");
    f.state.unavailable_cases.lock().unwrap().clear();
    let next = read_as(&f.service, "a", from(ReviewTaskSort::Due, Some(cursor)))
        .await
        .unwrap();
    assert_eq!(names(&next)[0], case(10));
}

#[tokio::test]
async fn a_cursor_on_a_hidden_case_is_opaque_and_bound_to_its_caller_and_query() {
    let f = desk(40).await;
    hide(&f, 5..10);
    let paced = PacedDesk::new(&f, Duration::from_millis(300));
    let first = paced
        .timed(read_as(
            &paced.service,
            "a",
            from(ReviewTaskSort::Due, None),
        ))
        .await
        .unwrap();
    assert_eq!(names(&first), (0..5).map(case).collect::<Vec<_>>());
    assert_eq!(first.status, PageStatus::BudgetExhausted);
    let cursor = first.next_cursor.expect("the walk can go on");
    let stands_on: String =
        f.db.query_one(
            "SELECT position_key->>'id' FROM casework_review_staffing_cursors WHERE cursor_id=$1",
            &[&cursor],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stands_on, case(9), "the next page does not read them again");
    let known: i64 =
        f.db.query_one(
            "SELECT (SELECT count(*) FROM casework_review_tasks WHERE task_id=$1)
                   +(SELECT count(*) FROM casework_review_requests WHERE request_id=$1)",
            &[&cursor],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(known, 0, "the cursor names no case");
    for (who, sort) in [("b", ReviewTaskSort::Due), ("a", ReviewTaskSort::Subject)] {
        assert!(matches!(
            read_as(&f.service, who, from(sort, Some(cursor))).await,
            Err(ReviewRuntimeError::ResultExpired)
        ));
    }
    let next = read_as(&f.service, "a", from(ReviewTaskSort::Due, Some(cursor)))
        .await
        .unwrap();
    assert_eq!(names(&next)[0], case(10));
}

#[tokio::test]
async fn a_page_time_spent_on_hidden_cases_gives_the_answer_of_a_silent_register() {
    let f = desk(40).await;
    hide(&f, 0..40);
    let paced = PacedDesk::new(&f, Duration::from_millis(300));
    let page = paced
        .timed(read_as(
            &paced.service,
            "a",
            from(ReviewTaskSort::Due, None),
        ))
        .await;
    assert!(
        matches!(page, Err(ReviewRuntimeError::SourceUnavailable)),
        "an empty page with a cursor would say that something is hidden: {page:?}"
    );
    let next = paced.timed(next_task(&paced.service)).await;
    assert!(matches!(next, Err(ReviewRuntimeError::SourceUnavailable)));
}

async fn task_of(f: &Fixture, index: usize) -> Uuid {
    f.db.query_one(
        "SELECT t.task_id FROM casework_review_tasks t
         JOIN casework_review_requests r ON r.request_id=t.request_id WHERE r.subject_id=$1",
        &[&case(index)],
    )
    .await
    .unwrap()
    .get(0)
}

async fn settle(f: &Fixture, task: Uuid) {
    let held = f.claim(task, "b").await;
    f.service
        .decide_review_task(
            &actor("b", CaseworkActsAs::Staff),
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            Some("source-staff"),
            "human-source-token",
            held.revision,
            &format!("settle-{task}"),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_case_that_moves_on_between_two_pages_does_not_stop_the_walk() {
    for change in ["claimed", "settled", "new-due-date", "hidden"] {
        for sort in [ReviewTaskSort::Due, ReviewTaskSort::Subject] {
            let f = desk(40).await;
            let first = read_as(&f.service, "a", from(sort, None)).await.unwrap();
            let shown = first.items.len();
            assert!(shown > 1);
            // The cursor stands on the last shown case; the one after it is next.
            for index in [shown - 1, shown] {
                let task = task_of(&f, index).await;
                match change {
                    "claimed" => {
                        f.claim(task, "b").await;
                    }
                    "settled" => settle(&f, task).await,
                    "new-due-date" => {
                        f.db.execute(
                            "UPDATE casework_review_tasks SET revision=revision+1,
                             deadline_at=deadline_at-interval '10 seconds' WHERE task_id=$1",
                            &[&task],
                        )
                        .await
                        .unwrap();
                    }
                    _ => hide(&f, [index]),
                }
            }
            let mut seen = names(&first);
            let mut cursor = first.next_cursor;
            while cursor.is_some() {
                let page = read_as(&f.service, "a", from(sort, cursor))
                    .await
                    .unwrap_or_else(|error| panic!("{change} by {sort:?}: {error:?}"));
                seen.extend(names(&page));
                cursor = page.next_cursor;
            }
            let gone = matches!(change, "settled" | "hidden");
            let expected = (0..40).filter(|index| !(gone && *index == shown)).map(case);
            assert_eq!(seen, expected.collect::<Vec<_>>(), "{change} by {sort:?}");
        }
    }
}

#[tokio::test]
async fn a_case_a_colleague_claims_during_the_read_is_not_missing_from_the_middle() {
    let f = desk(5).await;
    let (service, entered, release) = inbox_pagination::controlled_service(&f, true, None);
    let task = task_of(&f, 2).await;
    let claim = async {
        entered.notified().await;
        f.claim(task, "b").await;
        release.notify_one();
    };
    let (page, ()) = tokio::join!(
        read_as(&service, "a", from(ReviewTaskSort::Due, None)),
        claim
    );
    let page = page.unwrap();
    assert_eq!(names(&page), (0..5).map(case).collect::<Vec<_>>());
    assert!(matches!(page.items[2].state, ReviewTaskState::Held { .. }));
}

#[tokio::test]
async fn a_case_that_leaves_the_filter_during_the_read_is_not_shown() {
    let f = desk(5).await;
    f.db.execute("UPDATE casework_review_tasks SET ask_marker='waiting'", &[])
        .await
        .unwrap();
    let (service, entered, release) = inbox_pagination::controlled_service(&f, true, None);
    let task = task_of(&f, 2).await;
    let answer = async {
        entered.notified().await;
        f.db.execute(
            "UPDATE casework_review_tasks SET ask_marker='answered',revision=revision+1
             WHERE task_id=$1",
            &[&task],
        )
        .await
        .unwrap();
        release.notify_one();
    };
    let query = ReviewStaffingQuery {
        marker: Some(registry_casework_core::ReviewTaskMarker::Waiting),
        ..Default::default()
    };
    let (page, ()) = tokio::join!(read_as(&service, "a", query), answer);
    let expected = [0, 1, 3, 4].map(case);
    assert_eq!(names(&page.unwrap()), expected);
}

#[tokio::test]
async fn a_broken_case_after_a_full_page_does_not_refuse_that_page() {
    let f = desk(30).await;
    // The provider contract refuses a display reference this long.
    f.state
        .references
        .lock()
        .unwrap()
        .insert(case(25), "x".repeat(300));
    let first = read_as(&f.service, "a", from(ReviewTaskSort::Due, None))
        .await
        .unwrap();
    assert_eq!(names(&first), (0..25).map(case).collect::<Vec<_>>());
    assert_eq!(first.status, PageStatus::Complete);
    assert!(matches!(
        read_as(
            &f.service,
            "a",
            from(ReviewTaskSort::Due, first.next_cursor)
        )
        .await,
        Err(ReviewRuntimeError::SourceInvalid)
    ));
}

#[tokio::test]
async fn a_broken_case_behind_the_look_ahead_does_not_refuse_the_page() {
    let f = desk(8).await;
    // The page needs cases 0 and 1, and case 4 to know that another follows.
    hide(&f, [2, 3]);
    f.state
        .references
        .lock()
        .unwrap()
        .insert(case(5), "x".repeat(300));
    let query = ReviewStaffingQuery {
        limit: Some(2),
        ..from(ReviewTaskSort::Due, None)
    };
    let page = read_as(&f.service, "a", query).await.unwrap();
    assert_eq!(names(&page), [0, 1].map(case));
    assert_eq!(page.status, PageStatus::Complete);
    assert!(page.next_cursor.is_some());
}

/// The hints that the security page accepts. None of them names a case.
#[tokio::test]
async fn a_short_page_and_an_empty_last_page_can_hint_at_hidden_cases() {
    let f = desk(12).await;
    hide(&f, [2]);
    f.state.unavailable_cases.lock().unwrap().insert(case(5));
    let page = read_as(&f.service, "a", from(ReviewTaskSort::Due, None))
        .await
        .unwrap();
    assert_eq!(names(&page), [0, 1, 3, 4].map(case));
    assert_eq!(page.status, PageStatus::BudgetExhausted);
    f.state.unavailable_cases.lock().unwrap().clear();

    // The time ends before a case after the full page can be shown or ruled out.
    hide(&f, 2..12);
    let two = |cursor| ReviewStaffingQuery {
        limit: Some(2),
        ..from(ReviewTaskSort::Due, cursor)
    };
    let paced = PacedDesk::new(&f, Duration::from_millis(300));
    let full = paced
        .timed(read_as(&paced.service, "a", two(None)))
        .await
        .unwrap();
    assert_eq!(names(&full), [0, 1].map(case));
    let cursor = full.next_cursor.expect("another page may follow");
    let slow = paced
        .timed(read_as(&paced.service, "a", two(Some(cursor))))
        .await;
    assert!(
        matches!(slow, Err(ReviewRuntimeError::SourceUnavailable)),
        "{slow:?}"
    );
    let last = read_as(&f.service, "a", two(Some(cursor))).await.unwrap();
    assert!(last.items.is_empty() && last.next_cursor.is_none());
    assert_eq!(last.status, PageStatus::Complete);
}

#[tokio::test]
async fn a_silent_register_confirms_an_open_case_only_to_who_holds_its_exact_binding() {
    let f = desk(1).await;
    hide(&f, [0]);
    let held = f.request(&case(0)).subject;
    let exact = |digest| ReviewStaffingQuery {
        subject_source: Some(held.source.clone()),
        subject_type: Some(held.subject_type.clone()),
        subject_id: Some(held.id.clone()),
        subject_version: Some(held.version.clone()),
        subject_digest: Some(digest),
        ..Default::default()
    };
    let paced = PacedDesk::new(&f, Duration::from_secs(3));
    let known = paced
        .timed(read_as(&paced.service, "a", exact(held.digest.clone())))
        .await;
    assert!(matches!(known, Err(ReviewRuntimeError::SourceUnavailable)));
    let other = ContentDigest::for_bytes(b"other content");
    for (service, digest) in [(&paced.service, other), (&f.service, held.digest.clone())] {
        let page = read_as(service, "a", exact(digest)).await.unwrap();
        assert!(page.items.is_empty() && page.next_cursor.is_none());
        assert_eq!(page.status, PageStatus::Complete);
    }
}

/// A producer can say when an application was first submitted. Without a due
/// date that time alone orders the list, across its pages too.
#[tokio::test]
async fn cases_without_a_due_date_walk_in_the_order_they_were_first_submitted() {
    let f = desk(40).await;
    f.db.batch_execute(
        "UPDATE casework_review_requests SET first_submitted_at=
             TIMESTAMPTZ '2026-01-01 00:00:00Z'-(substr(subject_id,6)::int * interval '1 day');
         UPDATE casework_review_tasks t
         SET deadline_at=NULL,waiting_since=r.first_submitted_at
         FROM casework_review_requests r WHERE r.request_id=t.request_id",
    )
    .await
    .unwrap();
    let pages = walk(&f.service, ReviewTaskSort::Due).await;
    assert_eq!(walked(&pages), (0..40).rev().map(case).collect::<Vec<_>>());
    let pages = walk(&f.service, ReviewTaskSort::Subject).await;
    assert_eq!(walked(&pages), (0..40).map(case).collect::<Vec<_>>());
    let next = next_task(&f.service).await.unwrap().expect("a task");
    assert_eq!(next.subject.id, case(39));

    // A cursor of an earlier release names a place in the order of that release.
    let first = read_as(&f.service, "a", from(ReviewTaskSort::Due, None))
        .await
        .unwrap();
    f.db.batch_execute(
        "UPDATE casework_review_staffing_cursors
         SET position_key=position_key-'waitingSince'||jsonb_build_object('createdAt',now())",
    )
    .await
    .unwrap();
    assert!(matches!(
        read_as(
            &f.service,
            "a",
            from(ReviewTaskSort::Due, first.next_cursor)
        )
        .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
}

/// A review whose stored policy this release cannot read is in no list. The
/// source is not asked about it, so the page does not wait for its answer.
#[tokio::test]
async fn reviews_that_no_list_can_show_never_end_a_page() {
    let f = desk(40).await;
    let block = |cases: std::ops::Range<i32>| {
        let db = &f.db;
        async move {
            db.execute(
                "UPDATE casework_review_requests
                 SET policy_snapshot=jsonb_set(policy_snapshot,'{stages,0,excludeColleagues}','true')
                 WHERE substr(subject_id,6)::int >= $1 AND substr(subject_id,6)::int < $2",
                &[&cases.start, &cases.end],
            )
            .await
        }
    };
    assert_eq!(block(0..12).await.unwrap(), 12);
    assert_eq!(block(20..22).await.unwrap(), 2);
    hide(&f, [12, 30]);
    let expected = (13..20).chain(22..30).chain(31..40).map(case);
    let expected = expected.collect::<Vec<_>>();
    for pace in [Duration::ZERO, Duration::from_millis(200)] {
        let paced = PacedDesk::new(&f, pace);
        for sort in [ReviewTaskSort::Due, ReviewTaskSort::Subject] {
            let pages = paced.timed(walk(&paced.service, sort)).await;
            assert_eq!(walked(&pages), expected, "{sort:?} at {pace:?}");
        }
    }
    f.state.human_reads.store(0, Ordering::SeqCst);
    let next = next_task(&f.service).await.unwrap().expect("a task");
    assert_eq!(next.subject.id, case(13));
    assert!(f.state.human_reads.load(Ordering::SeqCst) <= 11);

    // The source is silent, and the reviews passed over are not to blame.
    let silent = PacedDesk::new(&f, Duration::from_secs(3));
    let page = silent
        .timed(read_as(
            &silent.service,
            "a",
            from(ReviewTaskSort::Due, None),
        ))
        .await;
    assert!(
        matches!(page, Err(ReviewRuntimeError::SourceUnavailable)),
        "{page:?}"
    );

    block(0..40).await.unwrap();
    let page = read_as(&f.service, "a", from(ReviewTaskSort::Due, None))
        .await
        .unwrap();
    assert!(page.items.is_empty() && page.next_cursor.is_none());
    assert_eq!(page.status, PageStatus::Complete);
    assert!(next_task(&f.service).await.unwrap().is_none());
}
