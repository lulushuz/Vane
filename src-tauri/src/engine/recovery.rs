use std::time::{Duration, Instant};

pub const MAX_CRASH_AUTO_RESTARTS: u32 = 3;
pub const CRASH_BACKOFF_SECS: [u64; 3] = [2, 5, 10];
pub const CRASH_WINDOW: Duration = Duration::from_secs(120);
pub const STABLE_UPTIME_RESET: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashRecoveryDecision {
    Restart {
        attempt: u32,
        max_attempts: u32,
        delay: Duration,
    },
    Exhausted {
        max_attempts: u32,
    },
}

#[derive(Debug, Default)]
pub struct CrashRestartTracker {
    attempts: u32,
    window_started_at: Option<Instant>,
    last_ready_at: Option<Instant>,
}

impl CrashRestartTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_ready(&mut self, now: Instant) {
        self.last_ready_at = Some(now);
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
        self.window_started_at = None;
        self.last_ready_at = None;
    }

    pub fn record_crash(&mut self, now: Instant) -> CrashRecoveryDecision {
        if let Some(ready_at) = self.last_ready_at {
            if now.saturating_duration_since(ready_at) >= STABLE_UPTIME_RESET {
                self.attempts = 0;
                self.window_started_at = None;
            }
        }
        if let Some(win) = self.window_started_at {
            if now.saturating_duration_since(win) >= CRASH_WINDOW {
                self.attempts = 0;
                self.window_started_at = None;
            }
        }
        self.last_ready_at = None;

        if self.attempts >= MAX_CRASH_AUTO_RESTARTS {
            return CrashRecoveryDecision::Exhausted {
                max_attempts: MAX_CRASH_AUTO_RESTARTS,
            };
        }

        self.attempts += 1;
        if self.window_started_at.is_none() {
            self.window_started_at = Some(now);
        }
        let delay_secs = CRASH_BACKOFF_SECS[(self.attempts - 1) as usize];
        CrashRecoveryDecision::Restart {
            attempt: self.attempts,
            max_attempts: MAX_CRASH_AUTO_RESTARTS,
            delay: Duration::from_secs(delay_secs),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_sequence_and_exhaustion_on_fourth_crash() {
        let base = Instant::now();
        let mut tracker = CrashRestartTracker::new();

        assert_eq!(
            tracker.record_crash(base),
            CrashRecoveryDecision::Restart {
                attempt: 1,
                max_attempts: 3,
                delay: Duration::from_secs(2),
            }
        );
        assert_eq!(
            tracker.record_crash(base + Duration::from_secs(3)),
            CrashRecoveryDecision::Restart {
                attempt: 2,
                max_attempts: 3,
                delay: Duration::from_secs(5),
            }
        );
        assert_eq!(
            tracker.record_crash(base + Duration::from_secs(10)),
            CrashRecoveryDecision::Restart {
                attempt: 3,
                max_attempts: 3,
                delay: Duration::from_secs(10),
            }
        );
        assert_eq!(
            tracker.record_crash(base + Duration::from_secs(25)),
            CrashRecoveryDecision::Exhausted { max_attempts: 3 }
        );
    }

    #[test]
    fn resets_after_stable_uptime() {
        let base = Instant::now();
        let mut tracker = CrashRestartTracker::new();
        assert!(matches!(
            tracker.record_crash(base),
            CrashRecoveryDecision::Restart { attempt: 1, .. }
        ));
        tracker.mark_ready(base + Duration::from_secs(2));
        assert_eq!(
            tracker.record_crash(base + Duration::from_secs(62)),
            CrashRecoveryDecision::Restart {
                attempt: 1,
                max_attempts: 3,
                delay: Duration::from_secs(2),
            }
        );
    }

    #[test]
    fn resets_after_crash_window_and_explicit_reset() {
        let base = Instant::now();
        let mut tracker = CrashRestartTracker::new();
        assert!(matches!(
            tracker.record_crash(base),
            CrashRecoveryDecision::Restart { attempt: 1, .. }
        ));
        assert!(matches!(
            tracker.record_crash(base + Duration::from_secs(5)),
            CrashRecoveryDecision::Restart { attempt: 2, .. }
        ));
        assert_eq!(
            tracker.record_crash(base + CRASH_WINDOW),
            CrashRecoveryDecision::Restart {
                attempt: 1,
                max_attempts: 3,
                delay: Duration::from_secs(2),
            }
        );

        tracker.reset();
        assert_eq!(
            tracker.record_crash(base + CRASH_WINDOW + Duration::from_secs(1)),
            CrashRecoveryDecision::Restart {
                attempt: 1,
                max_attempts: 3,
                delay: Duration::from_secs(2),
            }
        );
    }
}
