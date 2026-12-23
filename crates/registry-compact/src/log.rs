// SPDX-License-Identifier: Apache-2.0
//! The host's standard error, written by one thread of its own.
//!
//! Whoever reads it may stall, and a write to a full pipe then waits for ever.
//! Neither a restart nor a stop may wait with it, so everyone else only hands
//! a line over. A line that no longer fits is counted, not waited for.

use std::{
    collections::VecDeque,
    io::Write,
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

/// The lines kept for a reader that is slower than the host.
const KEPT_BYTES: usize = 8 * 1024 * 1024;
/// The longest the host's end waits for its last lines to be read.
pub(super) const FLUSH: Duration = Duration::from_secs(2);

static LOG: Log = Log::new(KEPT_BYTES);

struct Log {
    kept: Mutex<Kept>,
    changed: Condvar,
    limit: usize,
}

struct Kept {
    lines: VecDeque<Vec<u8>>,
    bytes: usize,
    lost: u64,
    /// Whether the thread holds a line it has not finished writing.
    writing: bool,
}

impl Log {
    const fn new(limit: usize) -> Self {
        Self {
            kept: Mutex::new(Kept {
                lines: VecDeque::new(),
                bytes: 0,
                lost: 0,
                writing: false,
            }),
            changed: Condvar::new(),
            limit,
        }
    }

    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn hand_over(&self, line: &[u8]) {
        let mut kept = self.kept();
        if kept.bytes + line.len() > self.limit {
            kept.lost += 1;
            return;
        }
        kept.bytes += line.len();
        kept.lines.push_back(line.to_vec());
        self.changed.notify_all();
    }

    /// Write the next line. Returns once it is written.
    fn write_next(&self, output: &mut impl Write) {
        let mut kept = self
            .changed
            .wait_while(self.kept(), |kept| kept.lines.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        let line = kept.lines.pop_front().unwrap_or_default();
        kept.bytes -= line.len();
        let lost = std::mem::take(&mut kept.lost);
        kept.writing = true;
        drop(kept);
        // Nobody is left to tell when standard error is closed.
        let _ = output.write_all(&line);
        if lost > 0 {
            let _ = writeln!(
                output,
                "{}",
                serde_json::json!({
                    "level": "WARN",
                    "message": "log lines were lost, because their reader was too slow",
                    "lines": lost,
                })
            );
        }
        self.kept().writing = false;
        self.changed.notify_all();
    }

    fn flush(&self, within: Duration) {
        let left = |kept: &mut Kept| kept.writing || !kept.lines.is_empty();
        drop(self.changed.wait_timeout_while(self.kept(), within, left));
    }
}

/// Start the thread that writes, and send panics its way too.
pub(super) fn start() -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("log".to_owned())
        .spawn(|| loop {
            LOG.write_next(&mut std::io::stderr());
        })?;
    std::panic::set_hook(Box::new(|panic| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        let mut text = format!("thread '{name}' {panic}");
        let backtrace = std::backtrace::Backtrace::capture();
        if backtrace.status() == std::backtrace::BacktraceStatus::Captured {
            text = format!("{text}\n{backtrace}");
        }
        line(&text);
    }));
    Ok(())
}

/// Hand over one line, without its end.
pub(super) fn line(text: &str) {
    LOG.hand_over(format!("{text}\n").as_bytes());
}

/// Give the reader a last moment to take what was handed over.
pub(super) fn flush() {
    LOG.flush(FLUSH);
}

/// Takes each record in one piece, as the subscriber writes it.
pub(super) struct Lines;

impl Write for Lines {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        LOG.hand_over(line);
        Ok(line.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_reader_that_stalls_costs_lines_and_never_time() {
        let log = Arc::new(Log::new(10));
        for line in ["one\n", "two\n", "too long\n", "3\n"] {
            log.hand_over(line.as_bytes());
        }
        // Nobody writes yet, so this gives up.
        log.flush(Duration::from_millis(10));
        let mut output = Vec::new();
        for _ in 0..3 {
            log.write_next(&mut output);
        }
        log.flush(Duration::from_secs(60));
        let output = String::from_utf8(output).unwrap();
        let lines = output.lines().collect::<Vec<_>>();
        assert_eq!((lines[0], &lines[2..]), ("one", &["two", "3"][..]));
        assert!(lines[1].contains("\"lines\":1"), "{output}");
    }

    #[test]
    fn the_last_line_counts_as_kept_until_it_is_written() {
        struct Stalled(std::sync::mpsc::Receiver<()>);
        impl Write for Stalled {
            fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.recv();
                Ok(line.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Arc::new(Log::new(10));
        let (read, stalled) = std::sync::mpsc::channel();
        log.hand_over(b"one\n");
        let writer = log.clone();
        let writing = std::thread::spawn(move || writer.write_next(&mut Stalled(stalled)));
        let begun = std::time::Instant::now();
        log.flush(Duration::from_millis(50));
        assert!(begun.elapsed() >= Duration::from_millis(50));
        read.send(()).unwrap();
        log.flush(Duration::from_secs(60));
        writing.join().unwrap();
    }
}
