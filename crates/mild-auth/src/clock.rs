//! Time source. The auth code asks a [`Clock`] for the time instead of calling `Utc::now()`,
//! so tests can use a [`FakeClock`] and move time forward (expire codes, reset rate limits).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};

/// Tells the current time.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> DateTime<Utc>;
}

/// The real time, from the operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// A clock that only moves when told to. Clones share the same time.
///
/// ```
/// use std::time::Duration;
/// use mild_auth::clock::{Clock, FakeClock};
///
/// let clock = FakeClock::new("2030-01-01T00:00:00Z".parse().unwrap());
/// clock.advance(Duration::from_secs(600));
/// assert_eq!(clock.now().to_rfc3339(), "2030-01-01T00:10:00+00:00");
/// ```
#[derive(Debug, Clone)]
pub struct FakeClock {
    now: Arc<Mutex<DateTime<Utc>>>,
}

impl FakeClock {
    /// A clock showing `start`.
    pub fn new(start: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(Mutex::new(start)),
        }
    }

    /// A clock showing the current time, rounded down to whole seconds
    /// (so values survive every database unchanged).
    pub fn at_system_time() -> Self {
        let now = Utc::now();
        Self::new(DateTime::from_timestamp(now.timestamp(), 0).unwrap_or(now))
    }

    /// Moves the clock forward by `by`.
    pub fn advance(&self, by: Duration) {
        let by = chrono::Duration::from_std(by).expect("duration fits chrono::Duration");
        *self.now.lock().unwrap() += by;
    }

    /// Sets the clock to `to`.
    pub fn set(&self, to: DateTime<Utc>) {
        *self.now.lock().unwrap() = to;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_follows_real_time() {
        let before = Utc::now();
        let now = SystemClock.now();
        assert!(now >= before && now <= Utc::now());
    }

    #[test]
    fn fake_clock_moves_only_when_told_and_clones_share_time() {
        let clock = FakeClock::new("2030-01-01T00:00:00Z".parse().unwrap());
        let shared = clock.clone();
        assert_eq!(clock.now(), clock.now());
        shared.advance(Duration::from_secs(15 * 60));
        assert_eq!(clock.now().to_rfc3339(), "2030-01-01T00:15:00+00:00");
        clock.set("2031-06-01T12:00:00Z".parse().unwrap());
        assert_eq!(shared.now().to_rfc3339(), "2031-06-01T12:00:00+00:00");
    }

    #[test]
    fn fake_clock_at_system_time_has_whole_seconds() {
        let clock = FakeClock::at_system_time();
        assert_eq!(clock.now().timestamp_subsec_nanos(), 0);
        assert!((Utc::now() - clock.now()).num_seconds() < 5);
    }
}
