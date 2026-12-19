use std::time::Duration;

use crate::error::WnclError;

/// Exponential backoff with a cap. Deliberately tiny: the policy that
/// matters is *whether* to retry (idempotency + error category),
/// not a sophisticated delay curve.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
        }
    }
}

impl RetryPolicy {
    pub fn from_max_retries(max_retries: u32) -> Self {
        Self {
            max_retries,
            ..Self::default()
        }
    }

    /// `attempt` is the number of retries already made (0-based).
    /// Non-idempotent requests are never retried automatically: a
    /// POST may already have executed on the server.
    pub fn should_retry(&self, error: &WnclError, attempt: u32, idempotent: bool) -> bool {
        idempotent && attempt < self.max_retries && error.is_retryable()
    }

    pub fn delay_for(&self, attempt: u32, error: &WnclError) -> Duration {
        if let WnclError::RateLimited {
            retry_after_secs: Some(secs),
        } = error
        {
            return Duration::from_secs(*secs).min(self.max_delay);
        }
        let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
        self.base_delay.saturating_mul(factor).min(self.max_delay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_retries_non_idempotent() {
        let policy = RetryPolicy::default();
        let err = WnclError::ProxyUnavailable("x".into());
        assert!(policy.should_retry(&err, 0, true));
        assert!(!policy.should_retry(&err, 0, false));
        assert!(!policy.should_retry(&err, 3, true));
    }

    #[test]
    fn backoff_grows_and_caps() {
        let policy = RetryPolicy::default();
        let err = WnclError::ConnectTimeout("x".into());
        assert_eq!(policy.delay_for(0, &err), Duration::from_millis(500));
        assert_eq!(policy.delay_for(1, &err), Duration::from_secs(1));
        assert_eq!(policy.delay_for(20, &err), Duration::from_secs(30));
    }

    #[test]
    fn honours_retry_after() {
        let policy = RetryPolicy::default();
        let err = WnclError::RateLimited {
            retry_after_secs: Some(7),
        };
        assert_eq!(policy.delay_for(0, &err), Duration::from_secs(7));
    }
}
