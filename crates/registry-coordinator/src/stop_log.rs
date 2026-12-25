// SPDX-License-Identifier: Apache-2.0
//! The service log's lines about runs that need a person.
//!
//! A line names the run, its workflow, step, state and code. It never carries
//! the applicant, the caller, the office, a value or another service's text.
//! `coordinator_runs_attention` stays the source for how many runs need a
//! person: these lines say that something happened. One outage can stop many
//! runs, so each code writes a few lines in a window and then one line with
//! the number it did not write one by one.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use uuid::Uuid;

/// The length of one window for one code.
const WINDOW: Duration = Duration::from_secs(60);
/// The most runs one code names in one window.
const LINES_PER_WINDOW: u32 = 5;

/// A run that a committed transaction left in `attention` or `failed`, or one
/// that goes on without telling its applicant that a correction is asked, or
/// without knowing whether a reminder went out.
#[derive(Clone, Debug)]
pub(crate) struct StoppedRun {
    pub run: Uuid,
    pub workflow: String,
    pub step: String,
    pub state: &'static str,
    pub code: String,
}

struct Window {
    started: Instant,
    written: u32,
    held_back: u64,
}

/// One window for each code that stopped a run lately, so one outage cannot
/// hide another problem. The codes are Coordinator's own, a closed set.
#[derive(Default)]
pub(crate) struct StopLog(Mutex<BTreeMap<String, Window>>);

impl StopLog {
    /// Write the line for one stopped run, or count it when its code has
    /// written enough in this window. Call it only after the commit.
    pub(crate) fn write(&self, stopped: &StoppedRun) {
        self.write_at(stopped, Instant::now());
    }

    fn write_at(&self, stopped: &StoppedRun, now: Instant) {
        // The windows are plain counters, so a poisoned lock is safe to reuse.
        let mut windows = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(window) = windows
            .get_mut(&stopped.code)
            .filter(|window| !window.is_over(now))
        {
            if window.written == LINES_PER_WINDOW {
                window.held_back = window.held_back.saturating_add(1);
                return;
            }
            window.written += 1;
        } else {
            let ended = windows.insert(
                stopped.code.clone(),
                Window {
                    started: now,
                    written: 1,
                    held_back: 0,
                },
            );
            if let Some(ended) = ended {
                ended.write_held_back(&stopped.code);
            }
        }
        tracing::warn!(
            run = %stopped.run,
            workflow = %stopped.workflow,
            step = %stopped.step,
            state = stopped.state,
            code = %stopped.code,
            "a run needs a person"
        );
    }

    /// Write one line for runs that one statement stopped together.
    pub(crate) fn write_many(code: &str, runs: u64) {
        if runs > 0 {
            tracing::warn!(code, runs, "runs need a person");
        }
    }

    /// Write the number each code held back in a window that is over, and
    /// forget that window. A service that stops writes every number.
    pub(crate) fn write_held_back(&self, stopping: bool) {
        self.write_held_back_at(stopping, Instant::now());
    }

    fn write_held_back_at(&self, stopping: bool, now: Instant) {
        let mut windows = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        windows.retain(|code, window| {
            if !stopping && !window.is_over(now) {
                return true;
            }
            window.write_held_back(code);
            false
        });
    }
}

/// Writes every number held back when it is dropped. A service has one from
/// its start, so that a start that fails writes them too.
pub(crate) struct WriteAtEnd(pub Arc<StopLog>);

impl Drop for WriteAtEnd {
    fn drop(&mut self) {
        self.0.write_held_back(true);
    }
}

impl Window {
    fn is_over(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started) >= WINDOW
    }

    fn write_held_back(&self, code: &str) {
        if self.held_back > 0 {
            tracing::warn!(
                code,
                runs = self.held_back,
                "more runs need a person than the log named one by one"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_testing::CapturedDiagnosticLogs;
    use serde_json::Value;

    fn stopped(code: &str) -> StoppedRun {
        StoppedRun {
            run: Uuid::new_v4(),
            workflow: "permit".into(),
            step: "register".into(),
            state: "attention",
            code: code.into(),
        }
    }

    fn lines(write: impl FnOnce()) -> Vec<Value> {
        let logs = CapturedDiagnosticLogs::default();
        tracing::dispatcher::with_default(&logs.subscriber(), write);
        logs.text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("a JSON log line"))
            .collect()
    }

    #[test]
    fn a_line_names_the_run_and_nothing_about_its_people() {
        let run = stopped("transport-uncertain");
        let lines = lines(|| StopLog::default().write(&run));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(
            lines[0]["fields"],
            serde_json::json!({
                "message": "a run needs a person",
                "run": run.run.to_string(),
                "workflow": "permit",
                "step": "register",
                "state": "attention",
                "code": "transport-uncertain",
            })
        );
    }

    #[test]
    fn an_outage_that_stops_many_runs_writes_five_lines_and_the_rest_as_a_number() {
        let log = StopLog::default();
        let start = Instant::now();
        let written = lines(|| {
            for _ in 0..200 {
                log.write_at(&stopped("transport-uncertain"), start);
            }
            log.write_held_back_at(false, start + WINDOW / 2);
        });
        assert_eq!(written.len(), 5, "{written:?}");
        let after = lines(|| {
            log.write_held_back_at(false, start + WINDOW);
            log.write_held_back_at(false, start + WINDOW * 2);
        });
        assert_eq!(after.len(), 1, "{after:?}");
        assert_eq!(after[0]["fields"]["code"], "transport-uncertain");
        assert_eq!(after[0]["fields"]["runs"], 195);
    }

    #[test]
    fn a_second_code_in_the_same_window_is_still_written() {
        let log = StopLog::default();
        let start = Instant::now();
        let written = lines(|| {
            for _ in 0..20 {
                log.write_at(&stopped("transport-uncertain"), start);
            }
            log.write_at(&stopped("mapping-invalid"), start);
        });
        assert_eq!(written.len(), 6, "{written:?}");
        assert_eq!(written[5]["fields"]["code"], "mapping-invalid");
    }

    #[test]
    fn a_new_window_first_writes_the_number_the_last_one_held_back() {
        let log = StopLog::default();
        let start = Instant::now();
        let written = lines(|| {
            for _ in 0..7 {
                log.write_at(&stopped("attempt-timeout"), start);
            }
            log.write_at(&stopped("attempt-timeout"), start + WINDOW);
        });
        assert_eq!(written.len(), 7, "{written:?}");
        assert_eq!(written[5]["fields"]["runs"], 2);
        assert_eq!(written[6]["fields"]["message"], "a run needs a person");
    }

    #[test]
    fn a_service_that_stops_writes_the_number_before_the_window_is_over() {
        let log = StopLog::default();
        let start = Instant::now();
        let written = lines(|| {
            for _ in 0..6 {
                log.write_at(&stopped("attempt-timeout"), start);
            }
            log.write_held_back_at(true, start);
        });
        assert_eq!(written.len(), 6, "{written:?}");
        assert_eq!(written[5]["fields"]["runs"], 1);
    }

    #[test]
    fn a_start_that_fails_writes_the_number_too() {
        fn start(log: &Arc<StopLog>) -> Result<(), &'static str> {
            let _numbers = WriteAtEnd(log.clone());
            for _ in 0..8 {
                log.write(&stopped("definition-refused"));
            }
            Err("listener-unavailable")
        }
        let written = lines(|| {
            start(&Arc::default()).expect_err("the start fails");
        });
        assert_eq!(written.len(), 6, "{written:?}");
        assert_eq!(written[5]["fields"]["code"], "definition-refused");
        assert_eq!(written[5]["fields"]["runs"], 3);
    }

    #[test]
    fn runs_stopped_by_one_statement_are_one_line_and_none_is_no_line() {
        let written = lines(|| {
            StopLog::write_many("restore-review-required", 50);
            StopLog::write_many("restore-review-required", 0);
        });
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["fields"]["runs"], 50);
    }
}
