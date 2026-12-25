//! How the scan of an npm version or a Docker tag shows in the API.

use artiferris_application::use_cases::artifact_scan::ScanReport;
use artiferris_domain::artifact_scan::{ArtifactScan, VulnerabilityCounts};
use serde::Serialize;
use time::OffsetDateTime;

/// `status` is one of `not_scanned`, `pending`, `scanning`, `scanned` and `failed`. Only `scanned` says the last scan
/// ended well: whatever result comes with another status is an earlier one.
#[derive(Serialize)]
pub(super) struct ScanStateResponse {
    status: &'static str,
    #[serde(with = "artiferris_domain::rfc3339::option")]
    requested_at: Option<OffsetDateTime>,
    #[serde(with = "artiferris_domain::rfc3339::option")]
    started_at: Option<OffsetDateTime>,
    #[serde(with = "artiferris_domain::rfc3339::option")]
    finished_at: Option<OffsetDateTime>,
    /// A stable code when `status` is `failed`.
    failure_reason: Option<&'static str>,
}

impl From<Option<&ArtifactScan>> for ScanStateResponse {
    fn from(scan: Option<&ArtifactScan>) -> Self {
        Self {
            status: scan.map_or("not_scanned", |scan| scan.status.as_str()),
            requested_at: scan.map(|scan| scan.requested_at),
            started_at: scan.and_then(|scan| scan.started_at),
            finished_at: scan.and_then(|scan| scan.finished_at),
            failure_reason: scan.and_then(|scan| scan.failure).map(|failure| failure.as_str()),
        }
    }
}

/// The state, and next to it the fields of the last result. Without a result those fields are absent, so that nothing
/// reads as "no vulnerability".
#[derive(Serialize)]
pub(super) struct ScanReportResponse<R> {
    #[serde(flatten)]
    state: ScanStateResponse,
    #[serde(flatten)]
    result: Option<R>,
}

impl<T, R: From<T>> From<ScanReport<T>> for ScanReportResponse<R> {
    fn from(report: ScanReport<T>) -> Self {
        Self { state: report.scan.as_ref().into(), result: report.result.map(R::from) }
    }
}

#[derive(Serialize)]
pub(super) struct VulnerabilitySummaryResponse {
    critical: i64,
    high: i64,
    medium: i64,
    low: i64,
}

/// For the lists: the state, and the counts of the last result (`null` without one).
#[derive(Serialize)]
pub(super) struct ScanSummaryResponse {
    scan: ScanStateResponse,
    vulnerability_summary: Option<VulnerabilitySummaryResponse>,
}

impl From<Option<ArtifactScan>> for ScanSummaryResponse {
    fn from(scan: Option<ArtifactScan>) -> Self {
        let counts = scan.as_ref().and_then(|scan| scan.vulnerabilities);
        Self {
            scan: scan.as_ref().into(),
            vulnerability_summary: counts.map(|VulnerabilityCounts { critical, high, medium, low }| VulnerabilitySummaryResponse { critical, high, medium, low }),
        }
    }
}
