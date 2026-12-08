use std::{
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const TOKEN: u128 = 1_000_000_000;
const BURST: u128 = 64 * TOKEN;

pub(super) struct Budget {
    reads: Arc<Semaphore>,
    bucket: Mutex<(Instant, u128)>,
}

impl Budget {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            reads: Arc::new(Semaphore::new(4)),
            bucket: Mutex::new((now, BURST)),
        }
    }

    pub(super) fn acquire(&self, now: Instant) -> Option<OwnedSemaphorePermit> {
        let slot = self.reads.clone().try_acquire_owned().ok()?;
        let mut bucket = self.bucket.lock().ok()?;
        let (previous, credit) = *bucket;
        let refill = 32 * now.saturating_duration_since(previous).as_nanos();
        let available = (credit + refill).min(BURST);
        *bucket = (now.max(previous), available.checked_sub(TOKEN)?);
        Some(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn all_digests_share_burst_refill_and_outstanding_slots() {
        let start = Instant::now();
        let budget = Budget::new(start);
        let slots: Vec<_> = (0..4).map(|_| budget.acquire(start).unwrap()).collect();
        assert!(budget.acquire(start).is_none());
        drop(slots);
        for _ in 4..64 {
            assert!(budget.acquire(start).is_some());
        }
        assert!(budget.acquire(start).is_none());
        assert!(budget.acquire(start + Duration::from_millis(31)).is_none());
        assert!(budget
            .acquire(start + Duration::from_micros(31_250))
            .is_some());
        for _ in 1..32 {
            assert!(budget.acquire(start + Duration::from_secs(1)).is_some());
        }
        assert!(budget.acquire(start + Duration::from_secs(1)).is_none());
    }
}
