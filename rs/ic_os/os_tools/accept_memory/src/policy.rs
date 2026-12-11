//! When to stop claiming memory before all of it, down to the reserve, is accepted.

use std::fmt;
use std::time::Duration;

pub const MIB: u64 = 1 << 20;
pub const GIB: u64 = 1 << 30;

pub struct Limits {
    /// Workers claim another chunk only while more than this much memory is unaccepted.
    pub floor: u64,
    /// How much of the claimed memory may come from memory that was already accepted, beyond the
    /// accepted free memory at the start.
    pub overdraw_slack: u64,
    /// The highest share of the time, in percent, during which a task may stall on memory.
    pub max_pressure_percent: f64,
    /// The most memory that the kernel may reclaim in the meantime.
    pub max_reclaim: u64,
    pub timeout: Duration,
}

/// The state when claiming started.
pub struct Baseline {
    pub unaccepted: u64,
    pub accepted_free: u64,
    /// Memory reclaimed since boot, if the kernel reports it.
    pub reclaimed: Option<u64>,
}

/// The state at a later point.
pub struct Sample {
    pub unaccepted: u64,
    /// The share of the last interval, in percent, during which a task stalled on memory, if the
    /// kernel reports memory pressure.
    pub pressure_percent: Option<f64>,
    /// Memory reclaimed since boot, if the baseline has it.
    pub reclaimed: Option<u64>,
    /// Memory locked so far, including that of chunks still being claimed.
    pub claimed: u64,
    pub elapsed: Duration,
}

#[derive(Debug, PartialEq)]
pub enum StopReason {
    MemoryPressure { percent: f64 },
    Reclaim { reclaimed: u64 },
    Overdraw { overdraw: u64 },
    Timeout { after: Duration },
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            StopReason::MemoryPressure { percent } => {
                write!(f, "tasks stalled on memory {percent:.1}% of the time")
            }
            StopReason::Reclaim { reclaimed } => write!(
                f,
                "the kernel reclaimed {} MiB in the meantime, evicting page cache or swapping",
                reclaimed / MIB
            ),
            StopReason::Overdraw { overdraw } => write!(
                f,
                "{} MiB of the claimed memory was not newly accepted, so the kernel isn't \
                 accepting memory as it is claimed",
                overdraw / MIB
            ),
            StopReason::Timeout { after } => write!(f, "timed out after {after:?}"),
        }
    }
}

/// Returns why claiming memory must stop now, if it must.
pub fn check(limits: &Limits, baseline: &Baseline, sample: &Sample) -> Option<StopReason> {
    // Other processes are stalling on memory, maybe because of the memory claimed.
    if let Some(percent) = sample.pressure_percent
        && percent > limits.max_pressure_percent
    {
        return Some(StopReason::MemoryPressure { percent });
    }

    // The kernel is evicting page cache or swapping, maybe to back the memory claimed. Unlike the
    // memory pressure, this counts reclaim that no task stalls on, such as in the background; and
    // unlike the overdraw, it counts reclaim whatever other processes allocate in the meantime.
    if let (Some(start), Some(now)) = (baseline.reclaimed, sample.reclaimed) {
        let reclaimed = now.saturating_sub(start);
        if reclaimed > limits.max_reclaim {
            return Some(StopReason::Reclaim { reclaimed });
        }
    }

    // Memory claimed should be memory that the kernel accepts for it, once the accepted free
    // memory runs out. Memory that other processes allocate in the meantime makes the kernel accept
    // more, which lowers the overdraw, so this misses memory claimed from reclaim meanwhile; the
    // reclaim check above catches that.
    let newly_accepted = baseline.unaccepted.saturating_sub(sample.unaccepted);
    let overdraw = sample.claimed.saturating_sub(newly_accepted);
    if overdraw > baseline.accepted_free.saturating_add(limits.overdraw_slack) {
        return Some(StopReason::Overdraw { overdraw });
    }

    if sample.elapsed > limits.timeout {
        return Some(StopReason::Timeout {
            after: limits.timeout,
        });
    }

    None
}

/// The share of `interval`, in percent, taken by `stall_us` microseconds of stalls.
pub fn pressure_percent(stall_us: u64, interval: Duration) -> f64 {
    let interval_us = interval.as_micros().max(1) as f64;
    stall_us as f64 * 100.0 / interval_us
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            floor: 17 * GIB,
            overdraw_slack: 4 * GIB,
            max_pressure_percent: 10.0,
            max_reclaim: 4 * GIB,
            timeout: Duration::from_secs(30 * 60),
        }
    }

    const BASELINE: Baseline = Baseline {
        unaccepted: 450 * GIB,
        accepted_free: 2 * GIB,
        reclaimed: Some(GIB),
    };

    /// A sample taken after `claimed` bytes were claimed, all of them newly accepted.
    fn healthy_sample(claimed: u64) -> Sample {
        Sample {
            unaccepted: BASELINE.unaccepted - claimed,
            pressure_percent: Some(0.0),
            reclaimed: BASELINE.reclaimed,
            claimed,
            elapsed: Duration::from_secs(60),
        }
    }

    #[test]
    fn continues_while_healthy() {
        assert_eq!(check(&limits(), &BASELINE, &healthy_sample(0)), None);
        assert_eq!(
            check(&limits(), &BASELINE, &healthy_sample(100 * GIB)),
            None
        );
    }

    #[test]
    fn stops_on_memory_pressure() {
        let at_limit = Sample {
            pressure_percent: Some(10.0),
            ..healthy_sample(GIB)
        };
        assert_eq!(check(&limits(), &BASELINE, &at_limit), None);

        let over_limit = Sample {
            pressure_percent: Some(10.5),
            ..healthy_sample(GIB)
        };
        assert_eq!(
            check(&limits(), &BASELINE, &over_limit),
            Some(StopReason::MemoryPressure { percent: 10.5 })
        );
    }

    #[test]
    fn ignores_memory_pressure_if_unreported() {
        let sample = Sample {
            pressure_percent: None,
            ..healthy_sample(GIB)
        };
        assert_eq!(check(&limits(), &BASELINE, &sample), None);
    }

    #[test]
    fn stops_on_reclaim() {
        let at_limit = Sample {
            reclaimed: Some(GIB + 4 * GIB),
            ..healthy_sample(GIB)
        };
        assert_eq!(check(&limits(), &BASELINE, &at_limit), None);

        let over_limit = Sample {
            reclaimed: Some(GIB + 4 * GIB + MIB),
            ..healthy_sample(GIB)
        };
        assert_eq!(
            check(&limits(), &BASELINE, &over_limit),
            Some(StopReason::Reclaim {
                reclaimed: 4 * GIB + MIB
            })
        );
    }

    #[test]
    fn stops_on_reclaim_that_memory_accepted_for_others_hides_from_overdraw() {
        // 10 GiB claimed from reclaimed memory, while other processes made the kernel accept 20 GiB.
        let sample = Sample {
            unaccepted: BASELINE.unaccepted - 20 * GIB,
            reclaimed: Some(GIB + 10 * GIB),
            ..healthy_sample(10 * GIB)
        };
        assert_eq!(
            check(&limits(), &BASELINE, &sample),
            Some(StopReason::Reclaim {
                reclaimed: 10 * GIB
            })
        );
    }

    #[test]
    fn ignores_reclaim_if_unreported() {
        let baseline = Baseline {
            reclaimed: None,
            ..BASELINE
        };
        let sample = Sample {
            reclaimed: None,
            ..healthy_sample(GIB)
        };
        assert_eq!(check(&limits(), &baseline, &sample), None);
    }

    #[test]
    fn stops_on_overdraw() {
        // 10 GiB claimed, of which 6 GiB was already accepted: the 2 GiB free plus 4 GiB of slack.
        let at_limit = Sample {
            unaccepted: BASELINE.unaccepted - 4 * GIB,
            ..healthy_sample(10 * GIB)
        };
        assert_eq!(check(&limits(), &BASELINE, &at_limit), None);

        let over_limit = Sample {
            unaccepted: BASELINE.unaccepted - 4 * GIB + MIB,
            ..healthy_sample(10 * GIB)
        };
        assert_eq!(
            check(&limits(), &BASELINE, &over_limit),
            Some(StopReason::Overdraw {
                overdraw: 6 * GIB + MIB
            })
        );
    }

    #[test]
    fn memory_accepted_for_others_offsets_overdraw() {
        // Other processes made the kernel accept more memory than was claimed.
        let sample = Sample {
            unaccepted: BASELINE.unaccepted - 20 * GIB,
            ..healthy_sample(10 * GIB)
        };
        assert_eq!(check(&limits(), &BASELINE, &sample), None);
    }

    #[test]
    fn stops_on_timeout() {
        let at_limit = Sample {
            elapsed: limits().timeout,
            ..healthy_sample(GIB)
        };
        assert_eq!(check(&limits(), &BASELINE, &at_limit), None);

        let over_limit = Sample {
            elapsed: limits().timeout + Duration::from_millis(1),
            ..healthy_sample(GIB)
        };
        assert_eq!(
            check(&limits(), &BASELINE, &over_limit),
            Some(StopReason::Timeout {
                after: limits().timeout
            })
        );
    }

    #[test]
    fn computes_pressure_percent() {
        assert_eq!(pressure_percent(0, Duration::from_secs(1)), 0.0);
        assert_eq!(pressure_percent(250_000, Duration::from_secs(1)), 25.0);
        assert_eq!(
            pressure_percent(1_000_000, Duration::from_millis(500)),
            200.0
        );
        assert_eq!(pressure_percent(10, Duration::ZERO), 1000.0);
    }
}
