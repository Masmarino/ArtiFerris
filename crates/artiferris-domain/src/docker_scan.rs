use std::collections::HashMap;

use async_trait::async_trait;
use time::OffsetDateTime;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::artifact_scan::ScanError;
use crate::error::DomainError;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockerVulnerability {
    pub id: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    /// Trivy's own string (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`UNKNOWN`), not normalized.
    pub severity: String,
    pub title: Option<String>,
    pub primary_url: Option<String>,
    /// When a later scan first reported it. `None` if it was already there the first time the artifact was scanned.
    #[serde(default, with = "crate::rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub discovered_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DockerScanReport {
    pub vulnerabilities: Vec<DockerVulnerability>,
    /// When the vulnerability database behind this report was published, if the scanner says.
    pub database_updated_at: Option<OffsetDateTime>,
}

#[async_trait]
pub trait DockerImageScannerPort: Send + Sync {
    /// `mint_registry_token` is called once the scan actually starts, not before it waits for a slot, so the token's short life
    /// isn't spent in the queue. The token is minted for this scan, never a client credential.
    async fn scan(
        &self,
        repository_name: &str,
        image_name: &str,
        reference: &str,
        platform: Option<&str>,
        mint_registry_token: &(dyn Fn() -> Result<String, DomainError> + Send + Sync),
    ) -> Result<DockerScanReport, ScanError>;
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockerImageScanResult {
    pub id: Uuid,
    pub docker_manifest_id: Uuid,
    #[serde(with = "crate::rfc3339")]
    pub scanned_at: OffsetDateTime,
    #[serde(default, with = "crate::rfc3339::option")]
    pub database_updated_at: Option<OffsetDateTime>,
    pub vulnerabilities: Vec<DockerVulnerability>,
}

impl DockerImageScanResult {
    /// Dates what `previous`, the last result for the same manifest, did not have. A new version of the package is not
    /// a new vulnerability.
    pub fn date_discoveries(&mut self, previous: Option<&Self>) {
        let Some(previous) = previous else { return };
        let known: HashMap<(&str, &str), Option<OffsetDateTime>> =
            previous.vulnerabilities.iter().map(|v| ((v.id.as_str(), v.package_name.as_str()), v.discovered_at)).collect();
        for vulnerability in &mut self.vulnerabilities {
            vulnerability.discovered_at = known.get(&(vulnerability.id.as_str(), vulnerability.package_name.as_str())).copied().unwrap_or(Some(self.scanned_at));
        }
    }
}

#[async_trait]
pub trait DockerImageScanRepositoryPort: Send + Sync {
    /// Keeps the last `artifact_scan::RESULTS_KEPT` results of the manifest.
    async fn save(&self, result: &DockerImageScanResult) -> Result<(), DomainError>;
    async fn find_latest_for_manifest(&self, docker_manifest_id: Uuid) -> Result<Option<DockerImageScanResult>, DomainError>;
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn vulnerability(id: &str, package: &str, version: &str) -> DockerVulnerability {
        DockerVulnerability {
            id: id.to_string(),
            package_name: package.to_string(),
            installed_version: version.to_string(),
            fixed_version: None,
            severity: "HIGH".to_string(),
            title: None,
            primary_url: None,
            discovered_at: None,
        }
    }

    fn result(scanned_at: OffsetDateTime, vulnerabilities: Vec<DockerVulnerability>) -> DockerImageScanResult {
        DockerImageScanResult { id: Uuid::new_v4(), docker_manifest_id: Uuid::nil(), scanned_at, database_updated_at: None, vulnerabilities }
    }

    #[test]
    fn a_vulnerability_a_later_scan_reports_first_is_dated_and_keeps_its_date() {
        let (monday, tuesday, friday) = (datetime!(2026-12-21 08:00 UTC), datetime!(2026-12-22 08:00 UTC), datetime!(2026-12-25 08:00 UTC));
        let mut first = result(monday, vec![vulnerability("CVE-1", "openssl", "3.0")]);
        first.date_discoveries(None);
        assert_eq!(first.vulnerabilities[0].discovered_at, None, "nothing is new the first time");

        let mut second = result(tuesday, vec![vulnerability("CVE-1", "openssl", "3.0"), vulnerability("CVE-2", "zlib", "1.3")]);
        second.date_discoveries(Some(&first));
        assert_eq!(second.vulnerabilities.iter().map(|v| v.discovered_at).collect::<Vec<_>>(), [None, Some(tuesday)]);

        let mut third = result(friday, vec![vulnerability("CVE-2", "zlib", "1.3"), vulnerability("CVE-2", "minizip", "1.3")]);
        third.date_discoveries(Some(&second));
        assert_eq!(third.vulnerabilities.iter().map(|v| v.discovered_at).collect::<Vec<_>>(), [Some(tuesday), Some(friday)]);
    }

    #[test]
    fn a_result_saved_before_discoveries_were_dated_still_reads() {
        let stored = serde_json::json!({ "id": "CVE-1", "package_name": "p", "installed_version": "1", "fixed_version": null, "severity": "LOW", "title": null, "primary_url": null });
        assert_eq!(serde_json::from_value::<DockerVulnerability>(stored.clone()).unwrap().discovered_at, None);
        assert_eq!(serde_json::to_value(vulnerability("CVE-1", "p", "1")).unwrap().get("discovered_at"), None);
    }
}
