// SPDX-License-Identifier: Apache-2.0
//! Another owner's clock may run slightly ahead of this one.
use chrono::{DateTime, TimeDelta, Utc};
use registry_flow::{Error, Result};

/// How far ahead the moment of a creation, issue or observation may lie.
/// An expiry never uses this tolerance.
pub(crate) const TOLERANCE_SECONDS: u32 = 60;

/// Beyond the tolerance a reply is unclear, not wrong. The ordinary lookup
/// asks again and an operator reads the cause in the log.
pub(crate) fn check_moment(at: DateTime<Utc>, now: DateTime<Utc>) -> Result<()> {
    if at.signed_duration_since(now) > TimeDelta::seconds(TOLERANCE_SECONDS.into()) {
        return Err(unclear());
    }
    Ok(())
}

/// The text names no owner and repeats no value from a reply.
pub(crate) fn unclear() -> Error {
    tracing::warn!(
        "a reply was not accepted because its times do not match the clock of this host; \
         check that both clocks are synchronised within {TOLERANCE_SECONDS} seconds"
    );
    Error::Unavailable
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{
        io,
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Everything the closure logs on this thread.
    pub(crate) fn logged<T>(run: impl FnOnce() -> T) -> (T, String) {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();
        let value = tracing::subscriber::with_default(subscriber, run);
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        (value, text)
    }

    #[test]
    fn a_moment_up_to_sixty_seconds_ahead_is_accepted() {
        let now = Utc::now();
        for milliseconds in [-86_400_000, 0, 20, 59_000, 60_000] {
            let (result, log) =
                logged(|| check_moment(now + TimeDelta::milliseconds(milliseconds), now));
            assert_eq!((result, log), (Ok(()), String::new()), "{milliseconds}");
        }
    }

    #[test]
    fn a_later_moment_is_unclear_and_the_log_names_the_clock_without_the_value() {
        let now = Utc::now();
        let at = now + TimeDelta::milliseconds(60_001);
        let (result, log) = logged(|| check_moment(at, now));
        assert_eq!(result, Err(Error::Unavailable));
        assert!(log.contains("WARN") && log.contains("clock"), "{log}");
        assert!(!log.contains(&at.format("%H:%M").to_string()), "{log}");
        assert!(!log.contains(&at.timestamp().to_string()), "{log}");
    }
}
