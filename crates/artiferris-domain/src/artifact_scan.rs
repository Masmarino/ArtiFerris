//! The state of an artifact's vulnerability scan, and the queue the scans go through.

use async_trait::async_trait;
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::error::{DomainError, EventStoreError};

/// Results kept for one artifact: the last one is what readers get, the others only help to look into a surprise.
pub const RESULTS_KEPT: i64 = 5;

/// What a scan is about. An artifact has one scan state, whatever the number of tags on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanTarget {
    NpmVersion(Uuid),
    DockerManifest(Uuid),
}

impl ScanTarget {
    pub fn kind(self) -> ScanKind {
        match self {
            Self::NpmVersion(_) => ScanKind::Npm,
            Self::DockerManifest(_) => ScanKind::Docker,
        }
    }
}

/// npm and Docker scans do not wait for each other: one calls a remote service, the other runs Trivy here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanKind {
    Npm,
    Docker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStatus {
    Pending,
    Scanning,
    Scanned,
    Failed,
}

impl ScanStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Scanning => "scanning",
            Self::Scanned => "scanned",
            Self::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        [Self::Pending, Self::Scanning, Self::Scanned, Self::Failed]
            .into_iter()
            .find(|status| status.as_str() == value)
            .ok_or_else(|| DomainError::Infrastructure(format!("unknown scan status: {value}")))
    }
}

/// Who asked for the scan. Periodic ones give way to the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOrigin {
    Published,
    Manual,
    Periodic,
}

impl ScanOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Manual => "manual",
            Self::Periodic => "periodic",
        }
    }
}

/// Why a scan failed, as a stable code: clients translate it, and the technical detail stays in the server's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanFailure {
    /// Not something the scanner can read: a signature, a chart, an index without a Linux image. Scanning again would
    /// not change it.
    Unsupported,
    TimedOut,
    /// The vulnerability database could not be reached or refreshed.
    DatabaseUnavailable,
    /// The public npm registry did not answer, so the dependency tree is not known.
    RegistryUnavailable,
    /// The server stopped during the scan, more than once.
    Interrupted,
    /// The artifact went away before its turn came.
    ArtifactUnavailable,
    ScannerError,
}

impl ScanFailure {
    const ALL: [Self; 7] =
        [Self::Unsupported, Self::TimedOut, Self::DatabaseUnavailable, Self::RegistryUnavailable, Self::Interrupted, Self::ArtifactUnavailable, Self::ScannerError];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::TimedOut => "timed_out",
            Self::DatabaseUnavailable => "database_unavailable",
            Self::RegistryUnavailable => "registry_unavailable",
            Self::Interrupted => "interrupted",
            Self::ArtifactUnavailable => "artifact_unavailable",
            Self::ScannerError => "scanner_error",
        }
    }

    /// A reason written by a later version reads as a plain scanner error.
    pub fn parse(value: &str) -> Self {
        Self::ALL.into_iter().find(|failure| failure.as_str() == value).unwrap_or(Self::ScannerError)
    }
}

/// A scan that came to nothing. `detail` is for the log only.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{}: {detail}", failure.as_str())]
pub struct ScanError {
    pub failure: ScanFailure,
    pub detail: String,
}

impl ScanError {
    pub fn new(failure: ScanFailure, detail: impl Into<String>) -> Self {
        Self { failure, detail: detail.into() }
    }
}

impl From<DomainError> for ScanError {
    fn from(error: DomainError) -> Self {
        Self::new(ScanFailure::ScannerError, error.to_string())
    }
}

impl From<EventStoreError> for ScanError {
    fn from(error: EventStoreError) -> Self {
        Self::new(ScanFailure::ScannerError, error.to_string())
    }
}

/// Vulnerabilities of the last result, in the four severities the console shows. Others are dropped.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VulnerabilityCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

impl VulnerabilityCounts {
    /// Case-insensitive; npm's "moderate" is Trivy's "medium".
    pub fn of<'a>(severities: impl Iterator<Item = &'a str>) -> Self {
        let mut counts = Self::default();
        for severity in severities {
            match severity.to_ascii_lowercase().as_str() {
                "critical" => counts.critical += 1,
                "high" => counts.high += 1,
                "medium" | "moderate" => counts.medium += 1,
                "low" => counts.low += 1,
                _ => {}
            }
        }
        counts
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactScan {
    pub target: ScanTarget,
    pub status: ScanStatus,
    pub requested_at: OffsetDateTime,
    /// Set while `Scanning`, and kept after.
    pub started_at: Option<OffsetDateTime>,
    /// Set once `Scanned` or `Failed`.
    pub finished_at: Option<OffsetDateTime>,
    /// Set when `Failed`.
    pub failure: Option<ScanFailure>,
    /// From the last scan that succeeded, whatever happened since. `None` if none ever did.
    pub vulnerabilities: Option<VulnerabilityCounts>,
}

/// The right to scan one artifact, held by one worker. Once another worker took over, `finish` and `release` do nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanClaim {
    pub id: Uuid,
    pub target: ScanTarget,
}

/// One row per artifact, shared by every instance: an artifact is never queued twice, and the queue never holds more
/// than there are artifacts.
#[async_trait]
pub trait ScanQueuePort: Send + Sync {
    /// Queues a scan and returns the state after it. One already waiting or running is left as it is.
    async fn request(&self, target: ScanTarget, origin: ScanOrigin) -> Result<ArtifactScan, DomainError>;
    async fn find(&self, target: ScanTarget) -> Result<Option<ArtifactScan>, DomainError>;
    async fn find_many(&self, targets: &[ScanTarget]) -> Result<Vec<ArtifactScan>, DomainError>;
    /// Takes the next waiting scan, if any. Two callers never get the same one.
    async fn claim(&self, kind: ScanKind) -> Result<Option<ScanClaim>, DomainError>;
    async fn finish(&self, claim: &ScanClaim, outcome: Result<VulnerabilityCounts, ScanFailure>) -> Result<(), DomainError>;
    /// Puts a scan back in the queue as if it had not started.
    async fn release(&self, claim: &ScanClaim) -> Result<(), DomainError>;
    /// Scans started before `started_before` belong to a server that is gone: they are queued again once, then marked
    /// `Interrupted`. Returns how many.
    async fn recover_abandoned(&self, started_before: OffsetDateTime) -> Result<u64, DomainError>;
    /// Queues the artifacts last scanned before `scanned_before`, or never, that carry a tag or were pulled since
    /// `pulled_since`: the oldest scans first, and never more than `max_waiting` periodic scans at a time for each kind.
    async fn enqueue_due(&self, scanned_before: OffsetDateTime, pulled_since: Date, max_waiting: i64) -> Result<u64, DomainError>;
    /// Remembers that these artifacts were pulled on `day`. Unknown ones are ignored.
    async fn record_pulls(&self, targets: &[ScanTarget], day: Date) -> Result<(), DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_status_and_failure_reads_back_what_it_wrote() {
        for status in [ScanStatus::Pending, ScanStatus::Scanning, ScanStatus::Scanned, ScanStatus::Failed] {
            assert_eq!(ScanStatus::parse(status.as_str()).unwrap(), status);
        }
        for failure in ScanFailure::ALL {
            assert_eq!(ScanFailure::parse(failure.as_str()), failure);
        }
        assert!(ScanStatus::parse("done").is_err());
        assert_eq!(ScanFailure::parse("from-a-later-version"), ScanFailure::ScannerError);
    }

    #[test]
    fn severities_are_counted_whatever_their_case_and_vocabulary() {
        let counts = VulnerabilityCounts::of(["CRITICAL", "high", "moderate", "Medium", "low", "UNKNOWN"].into_iter());
        assert_eq!(counts, VulnerabilityCounts { critical: 1, high: 1, medium: 2, low: 1 });
    }
}
