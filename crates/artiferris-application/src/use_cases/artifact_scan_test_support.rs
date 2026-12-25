use std::sync::Mutex;

use artiferris_domain::artifact_scan::{ArtifactScan, ScanClaim, ScanFailure, ScanKind, ScanOrigin, ScanQueuePort, ScanStatus, ScanTarget, VulnerabilityCounts};
use artiferris_domain::error::DomainError;
use async_trait::async_trait;
use time::{Date, OffsetDateTime};
use uuid::Uuid;

/// First come, first served, whatever the origin: the order the real queue follows is tested against PostgreSQL.
#[derive(Default)]
pub struct FakeScanQueue {
    pub scans: Mutex<Vec<(ArtifactScan, ScanOrigin)>>,
    pub claims: Mutex<Vec<ScanClaim>>,
    pub pulls: Mutex<Vec<(ScanTarget, Date)>>,
    /// The arguments of each `enqueue_due`, which answers `due`.
    pub enqueued: Mutex<Vec<(OffsetDateTime, Date, i64)>>,
    pub due: Mutex<u64>,
    /// Makes every write fail.
    pub failing: Mutex<bool>,
}

impl FakeScanQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a scan of `target` that ended well at `finished_at`.
    pub fn set_scanned(&self, target: ScanTarget, vulnerabilities: VulnerabilityCounts, finished_at: OffsetDateTime) {
        let scan = ArtifactScan {
            target,
            status: ScanStatus::Scanned,
            requested_at: finished_at,
            started_at: Some(finished_at),
            finished_at: Some(finished_at),
            failure: None,
            vulnerabilities: Some(vulnerabilities),
        };
        let mut scans = self.scans.lock().unwrap();
        scans.retain(|(scan, _)| scan.target != target);
        scans.push((scan, ScanOrigin::Published));
    }

    pub fn state_of(&self, target: ScanTarget) -> Option<ArtifactScan> {
        self.scans.lock().unwrap().iter().find(|(scan, _)| scan.target == target).map(|(scan, _)| scan.clone())
    }

    fn check(&self) -> Result<(), DomainError> {
        if *self.failing.lock().unwrap() { Err(DomainError::Infrastructure("db down".to_string())) } else { Ok(()) }
    }

    fn end(&self, claim: &ScanClaim, change: impl FnOnce(&mut ArtifactScan)) {
        let mut claims = self.claims.lock().unwrap();
        let Some(held) = claims.iter().position(|held| held.id == claim.id) else { return };
        claims.remove(held);
        if let Some((scan, _)) = self.scans.lock().unwrap().iter_mut().find(|(scan, _)| scan.target == claim.target) {
            change(scan);
        }
    }
}

#[async_trait]
impl ScanQueuePort for FakeScanQueue {
    async fn request(&self, target: ScanTarget, origin: ScanOrigin) -> Result<ArtifactScan, DomainError> {
        self.check()?;
        let mut scans = self.scans.lock().unwrap();
        let previous = scans.iter().position(|(scan, _)| scan.target == target);
        if let Some(position) = previous {
            if matches!(scans[position].0.status, ScanStatus::Pending | ScanStatus::Scanning) {
                return Ok(scans[position].0.clone());
            }
        }
        let vulnerabilities = previous.and_then(|position| scans.remove(position).0.vulnerabilities);
        let scan = ArtifactScan { target, status: ScanStatus::Pending, requested_at: OffsetDateTime::now_utc(), started_at: None, finished_at: None, failure: None, vulnerabilities };
        scans.push((scan.clone(), origin));
        Ok(scan)
    }

    async fn find(&self, target: ScanTarget) -> Result<Option<ArtifactScan>, DomainError> {
        Ok(self.state_of(target))
    }

    async fn find_many(&self, targets: &[ScanTarget]) -> Result<Vec<ArtifactScan>, DomainError> {
        Ok(targets.iter().filter_map(|target| self.state_of(*target)).collect())
    }

    async fn claim(&self, kind: ScanKind) -> Result<Option<ScanClaim>, DomainError> {
        self.check()?;
        let mut scans = self.scans.lock().unwrap();
        let Some((scan, _)) = scans.iter_mut().find(|(scan, _)| scan.status == ScanStatus::Pending && scan.target.kind() == kind) else { return Ok(None) };
        scan.status = ScanStatus::Scanning;
        scan.started_at = Some(OffsetDateTime::now_utc());
        let claim = ScanClaim { id: Uuid::new_v4(), target: scan.target };
        self.claims.lock().unwrap().push(claim);
        Ok(Some(claim))
    }

    async fn finish(&self, claim: &ScanClaim, outcome: Result<VulnerabilityCounts, ScanFailure>) -> Result<(), DomainError> {
        self.check()?;
        self.end(claim, |scan| {
            scan.finished_at = Some(OffsetDateTime::now_utc());
            match outcome {
                Ok(counts) => (scan.status, scan.vulnerabilities) = (ScanStatus::Scanned, Some(counts)),
                Err(failure) => (scan.status, scan.failure) = (ScanStatus::Failed, Some(failure)),
            }
        });
        Ok(())
    }

    async fn release(&self, claim: &ScanClaim) -> Result<(), DomainError> {
        self.check()?;
        self.end(claim, |scan| (scan.status, scan.started_at) = (ScanStatus::Pending, None));
        Ok(())
    }

    async fn recover_abandoned(&self, _started_before: OffsetDateTime) -> Result<u64, DomainError> {
        self.check()?;
        Ok(0)
    }

    async fn enqueue_due(&self, scanned_before: OffsetDateTime, pulled_since: Date, max_waiting: i64) -> Result<u64, DomainError> {
        self.check()?;
        self.enqueued.lock().unwrap().push((scanned_before, pulled_since, max_waiting));
        Ok(*self.due.lock().unwrap())
    }

    async fn record_pulls(&self, targets: &[ScanTarget], day: Date) -> Result<(), DomainError> {
        self.check()?;
        self.pulls.lock().unwrap().extend(targets.iter().map(|target| (*target, day)));
        Ok(())
    }
}
