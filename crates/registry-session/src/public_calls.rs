// SPDX-License-Identifier: Apache-2.0

//! Public calls leave only per-function outcome counts in Session's journal.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Serialize;
use time::OffsetDateTime;

use crate::clock::Clock;
use crate::journal::Journal;
use crate::pass::{AnswerEnded, EndedPass, PassHolder};

const WINDOW_SECONDS: i64 = 60;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum PublicOutcome {
    Served,
    RefusedAtAdmission,
    RefusedByProduct,
    Failed,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicCount<'a> {
    window_start: i64,
    window_end: i64,
    function: &'a str,
    declaration_digest: &'a str,
    outcome: PublicOutcome,
    count: u64,
}

type Counts = BTreeMap<(String, String, PublicOutcome), u64>;

#[derive(Default)]
struct Windows {
    counts: BTreeMap<i64, Counts>,
    dropped: usize,
}

pub(crate) struct PublicCalls {
    journal: Arc<Journal>,
    clock: Arc<dyn Clock>,
    boot: Instant,
    boot_utc: i64,
    windows: Mutex<Windows>,
    flushing: tokio::sync::Mutex<()>,
}

impl PublicCalls {
    pub(crate) fn new(journal: Arc<Journal>, clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            journal,
            boot: clock.now(),
            boot_utc: OffsetDateTime::now_utc().unix_timestamp(),
            clock,
            windows: Mutex::default(),
            flushing: tokio::sync::Mutex::default(),
        })
    }

    fn window_start(&self) -> i64 {
        let elapsed = self.clock.now().saturating_duration_since(self.boot);
        let second = self
            .boot_utc
            .saturating_add(i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX));
        second - second.rem_euclid(WINDOW_SECONDS)
    }

    pub(crate) async fn ready(&self) -> bool {
        self.journal.ready().await
    }

    pub(crate) fn record(&self, function: &str, digest: &str, outcome: PublicOutcome) {
        let mut windows = self.windows.lock().expect("public count windows");
        let count = windows
            .counts
            .entry(self.window_start())
            .or_default()
            .entry((function.to_owned(), digest.to_owned(), outcome))
            .or_default();
        *count = count.saturating_add(1);
        // The current minute and the preceding unflushed minute are enough
        // for the periodic writer. A stalled destination cannot grow memory.
        if windows.counts.len() > 2 {
            windows.counts.pop_first();
            windows.dropped = windows.dropped.saturating_add(1);
        }
    }

    /// Count a public pass's single completion. Signed passes have their
    /// own journal entries. An answer a clock cut, or that failed after it
    /// started, was not served.
    pub(crate) fn record_end(&self, ended: &EndedPass) -> bool {
        let PassHolder::Public { declaration } = &ended.holder else {
            return false;
        };
        let whole = matches!(
            ended.answer_ended,
            None | Some(AnswerEnded::Completed | AnswerEnded::CallerGone)
        );
        let outcome = match ended.status {
            Some(200..=399) if whole => PublicOutcome::Served,
            Some(400..=499) if ended.product_refused => PublicOutcome::RefusedByProduct,
            _ => PublicOutcome::Failed,
        };
        self.record(&ended.function, declaration, outcome);
        true
    }

    pub(crate) async fn flush(&self, stopping: bool) {
        let _flush = self.flushing.lock().await;
        let (ready, dropped) = {
            let mut windows = self.windows.lock().expect("public count windows");
            let mut ready = std::mem::take(&mut windows.counts);
            if !stopping {
                windows.counts = ready.split_off(&self.window_start());
            }
            (ready, std::mem::take(&mut windows.dropped))
        };
        if dropped != 0 {
            tracing::error!(
                windows = dropped,
                "public call audit windows could not be retained"
            );
        }
        for (window_start, counts) in ready {
            for ((function, declaration_digest, outcome), count) in counts {
                let record = PublicCount {
                    window_start,
                    window_end: window_start + WINDOW_SECONDS,
                    function: &function,
                    declaration_digest: &declaration_digest,
                    outcome,
                    count,
                };
                if let Err(error) = self.journal.record_public_count(&record).await {
                    tracing::error!(%error, "a public call audit window could not be written");
                    return;
                }
            }
        }
    }
}
