//! Memory-leak heuristic tracker.
//!
//! Maintains a rolling window of per-process RSS samples and applies a
//! linear-regression slope test to decide whether a process is leaking.
//! A "leak" is declared when:
//!   - The slope exceeds `leak_threshold_mb_per_hour`, AND
//!   - That condition has been true for `consecutive_hours` consecutive checks.

use chrono::{DateTime, Utc};
use std::collections::HashMap;

/// One RSS sample for a single process.
#[derive(Debug, Clone)]
pub struct MemSample {
    pub mem_mb: f64,
    pub recorded_at: DateTime<Utc>,
}

/// Aggregated leak verdict for a process.
#[derive(Debug, Clone)]
pub struct LeakVerdict {
    pub pid: i32,
    pub name: String,
    /// Estimated growth rate in MB/hour.
    pub slope_mb_per_hour: f64,
    /// How many consecutive check-cycles exceeded the threshold.
    pub consecutive_breaches: u32,
}

/// Per-process state maintained between scan cycles.
struct ProcessLeakState {
    name: String,
    samples: Vec<MemSample>,
    /// How many consecutive evaluation windows showed a leak trend.
    consecutive_breaches: u32,
}

pub struct MemoryTracker {
    /// Maximum number of hourly samples to keep per process (sliding window).
    window_size: usize,
    /// Growth-rate threshold (MB/hour) above which we suspect a leak.
    threshold_mb_per_hour: f64,
    /// How many consecutive windows must breach the threshold.
    required_consecutive: u32,
    state: HashMap<i32, ProcessLeakState>,
}

impl MemoryTracker {
    pub fn new(threshold_mb_per_hour: f64, required_consecutive: u32) -> Self {
        Self {
            // Keep 6 hours of data so we have enough points for regression.
            window_size: 6,
            threshold_mb_per_hour,
            required_consecutive,
            state: HashMap::new(),
        }
    }

    /// Record the current RSS for a process and return a `LeakVerdict` if the
    /// process is considered leaking, or `None` otherwise.
    pub fn record(&mut self, pid: i32, name: &str, mem_mb: f64) -> Option<LeakVerdict> {
        let entry = self.state.entry(pid).or_insert_with(|| ProcessLeakState {
            name: name.to_string(),
            samples: Vec::new(),
            consecutive_breaches: 0,
        });

        entry.name = name.to_string();
        entry.samples.push(MemSample {
            mem_mb,
            recorded_at: Utc::now(),
        });

        // Retain only the most recent `window_size` samples.
        if entry.samples.len() > self.window_size {
            let drain_count = entry.samples.len() - self.window_size;
            entry.samples.drain(..drain_count);
        }

        // Need at least 3 samples for a meaningful slope.
        if entry.samples.len() < 3 {
            return None;
        }

        let slope = linear_slope_mb_per_hour(&entry.samples);

        if slope > self.threshold_mb_per_hour {
            entry.consecutive_breaches += 1;
        } else {
            entry.consecutive_breaches = 0;
        }

        if entry.consecutive_breaches >= self.required_consecutive {
            Some(LeakVerdict {
                pid,
                name: entry.name.clone(),
                slope_mb_per_hour: slope,
                consecutive_breaches: entry.consecutive_breaches,
            })
        } else {
            None
        }
    }

    /// Remove state for processes that have exited.
    pub fn evict(&mut self, live_pids: &[i32]) {
        let live: std::collections::HashSet<i32> = live_pids.iter().copied().collect();
        self.state.retain(|pid, _| live.contains(pid));
    }

    /// Reset the consecutive-breach counter for a PID after a successful restart.
    pub fn reset_breach_count(&mut self, pid: i32) {
        if let Some(state) = self.state.get_mut(&pid) {
            state.consecutive_breaches = 0;
            state.samples.clear();
        }
    }
}

/// Compute the slope (MB/hour) of a least-squares linear regression over the samples.
fn linear_slope_mb_per_hour(samples: &[MemSample]) -> f64 {
    let n = samples.len() as f64;
    if n < 2.0 {
        return 0.0;
    }

    // Use the timestamp of the first sample as the origin to keep numbers small.
    let t0 = samples[0].recorded_at.timestamp() as f64;

    let mut sum_x = 0.0_f64;
    let mut sum_y = 0.0_f64;
    let mut sum_xx = 0.0_f64;
    let mut sum_xy = 0.0_f64;

    for s in samples {
        // x is elapsed hours since the first sample.
        let x = (s.recorded_at.timestamp() as f64 - t0) / 3600.0;
        let y = s.mem_mb;
        sum_x += x;
        sum_y += y;
        sum_xx += x * x;
        sum_xy += x * y;
    }

    let denom = n * sum_xx - sum_x * sum_x;
    if denom.abs() < 1e-9 {
        return 0.0;
    }

    (n * sum_xy - sum_x * sum_y) / denom
}
