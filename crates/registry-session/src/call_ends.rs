// SPDX-License-Identifier: Apache-2.0

//! The end of each function call's pass in the audit journal.
//!
//! A pass ends once, when the pass table lets it go. Its end is written
//! without holding up the request that let it go: a write the journal refuses
//! is logged, and nothing waits on it. When the service stops, every pass
//! still held ends, and the stop waits a bounded time for those writes.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use crate::journal::Journal;
use crate::pass::{EndedPass, PassTable};
use crate::public_calls::PublicCalls;

/// Writes the ends of passes, and knows how many writes are still running.
pub struct CallEnds {
    journal: Arc<Journal>,
    pending: AtomicUsize,
    settled: Notify,
}

impl CallEnds {
    #[must_use]
    pub fn new(journal: Arc<Journal>) -> Arc<Self> {
        Arc::new(Self {
            journal,
            pending: AtomicUsize::new(0),
            settled: Notify::new(),
        })
    }

    /// Write `ended` in its own task.
    pub fn record(self: &Arc<Self>, ended: EndedPass) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!("the end of a function call could not be audited: no runtime");
            return;
        };
        self.pending.fetch_add(1, Ordering::SeqCst);
        let ends = self.clone();
        runtime.spawn(async move {
            ends.write(&ended).await;
            if ends.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
                ends.settled.notify_waiters();
            }
        });
    }

    async fn write(&self, ended: &EndedPass) {
        if let Err(error) = self.journal.record_end(ended).await {
            tracing::error!(%error, "the end of a function call could not be audited");
        }
    }

    /// Wait until no end is being written.
    pub async fn settled(&self) {
        loop {
            let notified = self.settled.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.pending.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// The passes of a running service and where their ends are written, for
/// its stop.
#[derive(Clone)]
pub struct LiveCalls {
    pub(crate) passes: Arc<PassTable>,
    pub(crate) ends: Option<Arc<CallEnds>>,
    pub(crate) public_calls: Option<Arc<PublicCalls>>,
}

impl LiveCalls {
    /// End every pass the table holds, those still working as stopped, and
    /// wait at most `within` for their ends, and any already being written,
    /// to reach the journal.
    pub async fn end_all(&self, within: Duration) {
        let ended = self.passes.end_all();
        let Some(ends) = &self.ends else {
            if !ended.is_empty() {
                tracing::warn!(
                    count = ended.len(),
                    "call passes ended with no journal to record their end"
                );
            }
            return;
        };
        for pass in ended {
            if self
                .public_calls
                .as_ref()
                .is_some_and(|calls| calls.record_end(&pass))
            {
                continue;
            }
            ends.record(pass);
        }
        let settle = async {
            ends.settled().await;
            if let Some(calls) = &self.public_calls {
                calls.flush(true).await;
            }
        };
        if tokio::time::timeout(within, settle).await.is_err() {
            tracing::error!(
                "the service stopped before the end of every function call was audited"
            );
        }
    }
}
