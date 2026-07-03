use std::path::PathBuf;
#[derive(Debug, Clone)]
pub struct ProcessStats {
    pub pid: i32,
    pub name: String,
    pub cmdline: String,
    pub cpu_percent: f32,
    pub mem_mb: f64,
    pub open_files: Option<usize>,
}

#[derive(Debug, Clone)]
pub enum AnomalyKind {
    SustainedHighCpu,
    RapidMemoryGrowth,
    MemoryLeakTrend,
    MaxMemoryExceeded,
}

impl AnomalyKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SustainedHighCpu => "sustained_high_cpu",
            Self::RapidMemoryGrowth => "rapid_memory_growth",
            Self::MemoryLeakTrend => "memory_leak_trend",
            Self::MaxMemoryExceeded => "max_memory_exceeded",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ActionOutcome {
    DryRun,
    GracefulTerminated,
    ForceKilled,
    SignalFailed(String),
    Skipped(String),
}

impl ActionOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::GracefulTerminated => "graceful_terminated",
            Self::ForceKilled => "force_killed",
            Self::SignalFailed(_) => "signal_failed",
            Self::Skipped(_) => "skipped",
        }
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::SignalFailed(detail) | Self::Skipped(detail) => Some(detail.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DumpRecord {
    pub pid: i32,
    pub path: PathBuf,
    pub captured_at: String,
}

#[derive(Debug, Default, Clone)]
pub struct CleanupReport {
    pub scanned_files: usize,
    pub skipped_recent: usize,
    pub skipped_open: usize,
    pub candidates: usize,
    pub deleted: usize,
    pub bytes_reclaimable: u64,
    pub bytes_deleted: u64,
    pub dry_run: bool,
}
