//! Asking for scans, running the ones that wait, and asking again for the artifacts whose last scan is getting old.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use artiferris_domain::artifact_scan::{ArtifactScan, ScanError, ScanFailure, ScanKind, ScanOrigin, ScanQueuePort, ScanStatus, ScanTarget, VulnerabilityCounts};
use artiferris_domain::docker_registry::{DockerImageName, DockerManifestRepositoryPort};
use artiferris_domain::npm_package::{NpmPackageName, NpmPackageRepositoryPort, NpmVersion};
use artiferris_domain::organization::PUBLIC_ORGANIZATION_ID;
use artiferris_domain::system_settings::SystemSettingsPort;
use futures::FutureExt;
use time::OffsetDateTime;
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use crate::error::ApplicationError;
use crate::use_cases::docker_scan::ScanDockerImageUseCase;
use crate::use_cases::npm_dependency_scan::ScanDependencyTreeUseCase;

/// How often a worker with nothing to do looks for scans queued by another instance. Its own are announced.
const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// Pause after the queue could not be read.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// Past this a scan is stopped, whatever its own limits.
const SCAN_DEADLINE: Duration = Duration::from_secs(15 * 60);
/// A scan still marked as running after this long has no worker left. Longer than `SCAN_DEADLINE`.
const ABANDONED_AFTER: time::Duration = time::Duration::minutes(20);
/// Minimum age of a successful scan before someone can ask for another one of the same artifact.
const MANUAL_INTERVAL: time::Duration = time::Duration::seconds(30);
/// An artifact without a tag is still scanned if it was pulled within this many days.
const PULLED_WITHIN: time::Duration = time::Duration::days(30);
/// Periodic scans waiting at a time, per kind: the rest is queued as these are done.
const MAX_WAITING_RESCANS: i64 = 200;

/// The state of an artifact's scan next to its last result, which outlives a rescan or a failure.
pub struct ScanReport<R> {
    /// `None` if a scan was never asked for.
    pub scan: Option<ArtifactScan>,
    pub result: Option<R>,
}

impl<R> ScanReport<R> {
    pub fn none() -> Self {
        Self { scan: None, result: None }
    }
}

/// Tells this instance's workers that a scan is waiting.
#[derive(Default)]
pub struct ScanWakeup {
    npm: Notify,
    docker: Notify,
}

impl ScanWakeup {
    fn of(&self, kind: ScanKind) -> &Notify {
        match kind {
            ScanKind::Npm => &self.npm,
            ScanKind::Docker => &self.docker,
        }
    }
}

pub struct RequestArtifactScanUseCase {
    packages: Arc<dyn NpmPackageRepositoryPort>,
    manifests: Arc<dyn DockerManifestRepositoryPort>,
    queue: Arc<dyn ScanQueuePort>,
    wakeup: Arc<ScanWakeup>,
}

impl RequestArtifactScanUseCase {
    pub fn new(packages: Arc<dyn NpmPackageRepositoryPort>, manifests: Arc<dyn DockerManifestRepositoryPort>, queue: Arc<dyn ScanQueuePort>, wakeup: Arc<ScanWakeup>) -> Self {
        Self { packages, manifests, queue, wakeup }
    }

    pub async fn npm_version(&self, repository_id: Uuid, name: &NpmPackageName, version: &NpmVersion, origin: ScanOrigin) -> Result<ArtifactScan, ApplicationError> {
        let package = self.packages.find_package(repository_id, name).await?.ok_or(ApplicationError::NpmPackageNotFound)?;
        let version = self.packages.find_version(package.id, version).await?.ok_or(ApplicationError::NpmVersionNotFound)?;
        self.request(ScanTarget::NpmVersion(version.id), origin).await
    }

    pub async fn docker_tag(&self, repository_id: Uuid, image_name: &DockerImageName, tag: &str, origin: ScanOrigin) -> Result<ArtifactScan, ApplicationError> {
        let manifest = self.manifests.find_manifest_by_tag(repository_id, image_name, tag).await?.ok_or(ApplicationError::DockerManifestNotFound)?;
        self.request(ScanTarget::DockerManifest(manifest.id), origin).await
    }

    async fn request(&self, target: ScanTarget, origin: ScanOrigin) -> Result<ArtifactScan, ApplicationError> {
        if let Some(scan) = self.queue.find(target).await?.filter(|scan| scan.status == ScanStatus::Scanned) {
            match origin {
                // The same image pushed under another tag: its content is known already.
                ScanOrigin::Published => return Ok(scan),
                ScanOrigin::Manual if scan.finished_at.is_some_and(|at| OffsetDateTime::now_utc() - at < MANUAL_INTERVAL) => return Err(ApplicationError::DependencyScanRateLimited),
                ScanOrigin::Manual | ScanOrigin::Periodic => {}
            }
        }
        let scan = self.queue.request(target, origin).await?;
        self.wakeup.of(target.kind()).notify_one();
        Ok(scan)
    }
}

/// Queues the scans that are due and gives back those whose server went away.
pub struct ScheduleRescansUseCase {
    queue: Arc<dyn ScanQueuePort>,
    settings: Arc<dyn SystemSettingsPort>,
    wakeup: Arc<ScanWakeup>,
}

impl ScheduleRescansUseCase {
    pub fn new(queue: Arc<dyn ScanQueuePort>, settings: Arc<dyn SystemSettingsPort>, wakeup: Arc<ScanWakeup>) -> Self {
        Self { queue, settings, wakeup }
    }

    /// Returns how many periodic scans were queued.
    pub async fn execute(&self) -> Result<u64, ApplicationError> {
        let now = OffsetDateTime::now_utc();
        let recovered = self.queue.recover_abandoned(now - ABANDONED_AFTER).await?;
        if recovered > 0 {
            tracing::warn!(recovered, "scans interrupted by a server stop were queued again, or marked as failed the second time");
        }
        let interval_hours = self.settings.get(PUBLIC_ORGANIZATION_ID).await?.rescan_interval_hours;
        let queued = if interval_hours > 0 {
            self.queue.enqueue_due(now - time::Duration::hours(i64::from(interval_hours)), (now - PULLED_WITHIN).date(), MAX_WAITING_RESCANS).await?
        } else {
            0
        };
        if recovered + queued > 0 {
            self.wakeup.npm.notify_one();
            self.wakeup.docker.notify_one();
        }
        Ok(queued)
    }
}

/// Runs the waiting scans. One call to `run_forever` is one worker.
pub struct RunArtifactScansUseCase {
    queue: Arc<dyn ScanQueuePort>,
    npm: Arc<ScanDependencyTreeUseCase>,
    docker: Arc<ScanDockerImageUseCase>,
    wakeup: Arc<ScanWakeup>,
}

impl RunArtifactScansUseCase {
    pub fn new(queue: Arc<dyn ScanQueuePort>, npm: Arc<ScanDependencyTreeUseCase>, docker: Arc<ScanDockerImageUseCase>, wakeup: Arc<ScanWakeup>) -> Self {
        Self { queue, npm, docker, wakeup }
    }

    /// Until `stop` turns true (or its sender goes). A scan under way then goes back to the queue: an image scan reads
    /// from this very server, so it could not end well.
    pub async fn run_forever(&self, kind: ScanKind, mut stop: watch::Receiver<bool>) {
        while !*stop.borrow() {
            let pause = match self.run_next(kind, &mut stop).await {
                Ok(true) => continue,
                Ok(false) => POLL_INTERVAL,
                Err(e) => {
                    tracing::warn!("the scan queue could not be read or updated, will retry: {e}");
                    RETRY_INTERVAL
                }
            };
            tokio::select! {
                _ = stop.wait_for(|stop| *stop) => return,
                () = self.wakeup.of(kind).notified() => {}
                () = tokio::time::sleep(pause) => {}
            }
        }
    }

    /// Runs one waiting scan, and says whether there was one.
    pub async fn run_next(&self, kind: ScanKind, stop: &mut watch::Receiver<bool>) -> Result<bool, ApplicationError> {
        let Some(claim) = self.queue.claim(kind).await? else { return Ok(false) };
        let outcome = tokio::select! {
            biased;
            _ = stop.wait_for(|stop| *stop) => None,
            outcome = self.scan(claim.target) => Some(outcome),
        };
        match outcome {
            None => self.queue.release(&claim).await?,
            Some(Ok(counts)) => self.queue.finish(&claim, Ok(counts)).await?,
            Some(Err(error)) => {
                match error.failure {
                    ScanFailure::Unsupported | ScanFailure::ArtifactUnavailable => tracing::debug!("{:?} was not scanned: {error}", claim.target),
                    _ => tracing::warn!("the scan of {:?} failed: {error}", claim.target),
                }
                self.queue.finish(&claim, Err(error.failure)).await?;
            }
        }
        Ok(true)
    }

    async fn scan(&self, target: ScanTarget) -> Result<VulnerabilityCounts, ScanError> {
        let scan = async {
            Ok(match target {
                ScanTarget::NpmVersion(id) => VulnerabilityCounts::of(self.npm.execute(id).await?.findings.iter().map(|f| f.advisory.severity.as_str())),
                ScanTarget::DockerManifest(id) => VulnerabilityCounts::of(self.docker.execute(id).await?.vulnerabilities.iter().map(|v| v.severity.as_str())),
            })
        };
        // What is scanned comes from outside: a panic on it must cost this scan, not the worker.
        match tokio::time::timeout(SCAN_DEADLINE, AssertUnwindSafe(scan).catch_unwind()).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Err(ScanError::new(ScanFailure::ScannerError, "the scan panicked")),
            Err(_) => Err(ScanError::new(ScanFailure::TimedOut, "the scan outlasted its deadline")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use artiferris_domain::docker_registry::{Digest, DockerManifest, DockerMediaType};
    use artiferris_domain::docker_scan::DockerVulnerability;
    use artiferris_domain::package_repository::{PackageRepositorySummary, RepositoryFormat, RepositoryType};
    use artiferris_domain::system_settings::SystemSettings;

    use super::*;
    use crate::use_cases::admin_test_support::FakeSystemSettings;
    use crate::use_cases::artifact_scan_test_support::FakeScanQueue;
    use crate::use_cases::docker_test_support::{FakeDockerImageScanResults, FakeDockerImageScanner, FakeDockerManifestRepository, FakeDockerTokenIssuer, FakeRepositories};
    use crate::use_cases::npm_test_support::{FakeDependencyAuditResults, FakeNpmAudit, FakePackages, FakeRemoteRegistry};

    struct Harness {
        queue: Arc<FakeScanQueue>,
        manifests: Arc<FakeDockerManifestRepository>,
        scanner: Arc<FakeDockerImageScanner>,
        run: Arc<RunArtifactScansUseCase>,
        request: RequestArtifactScanUseCase,
        repository_id: Uuid,
        image: DockerImageName,
        target: ScanTarget,
    }

    /// One image tagged `latest`, in which the scanner finds one high vulnerability.
    async fn harness() -> Harness {
        let repository_id = Uuid::new_v4();
        let repositories = Arc::new(FakeRepositories::new());
        repositories.insert(PackageRepositorySummary {
            id: repository_id,
            organization_id: Uuid::new_v4(),
            name: "r".to_string(),
            format: RepositoryFormat::Docker,
            repo_type: RepositoryType::Hosted,
            remote_url: None,
            remote_username: None,
            remote_password: None,
            quota_bytes: None,
            retention_keep_last_n: None,
            is_public: false,
            group_members: vec![],
        });
        let image = DockerImageName::parse("app").unwrap();
        let manifests = Arc::new(FakeDockerManifestRepository::new());
        let manifest = DockerManifest {
            id: Uuid::new_v4(),
            package_repository_id: repository_id,
            image_name: image.clone(),
            digest: Digest::of(b"{}"),
            media_type: DockerMediaType::OciManifest,
            body: b"{}".to_vec(),
            created_at: OffsetDateTime::now_utc(),
        };
        manifests.insert_manifest(&manifest, &[]).await.unwrap();
        manifests.set_tag(repository_id, &image, "latest", manifest.id).await.unwrap();
        let vulnerability = DockerVulnerability {
            id: "CVE-1".to_string(),
            package_name: "p".to_string(),
            installed_version: "1".to_string(),
            fixed_version: None,
            severity: "HIGH".to_string(),
            title: None,
            primary_url: None,
            discovered_at: None,
        };
        let scanner = Arc::new(FakeDockerImageScanner::new(vec![vulnerability]));
        let (queue, wakeup, packages) = (Arc::new(FakeScanQueue::new()), Arc::new(ScanWakeup::default()), Arc::new(FakePackages::new()));
        let npm = ScanDependencyTreeUseCase::new(packages.clone(), Arc::new(FakeRemoteRegistry::new()), Arc::new(FakeNpmAudit::new(vec![])), Arc::new(FakeDependencyAuditResults::new()));
        let docker = ScanDockerImageUseCase::new(manifests.clone(), repositories, Arc::new(FakeDockerTokenIssuer::new()), scanner.clone(), Arc::new(FakeDockerImageScanResults::new()));
        Harness {
            run: Arc::new(RunArtifactScansUseCase::new(queue.clone(), Arc::new(npm), Arc::new(docker), wakeup.clone())),
            request: RequestArtifactScanUseCase::new(packages, manifests.clone(), queue.clone(), wakeup),
            queue,
            manifests,
            scanner,
            repository_id,
            image,
            target: ScanTarget::DockerManifest(manifest.id),
        }
    }

    impl Harness {
        async fn ask(&self, origin: ScanOrigin) -> Result<ArtifactScan, ApplicationError> {
            self.request.docker_tag(self.repository_id, &self.image, "latest", origin).await
        }

        async fn run_next(&self) -> bool {
            let (_keep, mut stop) = watch::channel(false);
            self.run.run_next(ScanKind::Docker, &mut stop).await.unwrap()
        }

        fn state(&self) -> ArtifactScan {
            self.queue.state_of(self.target).unwrap()
        }

        async fn until(&self, status: ScanStatus) {
            tokio::time::timeout(Duration::from_secs(5), async {
                while self.state().status != status {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("still {:?}, expected {status:?}", self.state().status));
        }
    }

    #[tokio::test]
    async fn a_scan_goes_from_pending_to_scanned_with_its_counts() {
        let h = harness().await;
        assert_eq!(h.ask(ScanOrigin::Published).await.unwrap().status, ScanStatus::Pending);

        assert!(h.run_next().await);

        let state = h.state();
        assert_eq!((state.status, state.vulnerabilities), (ScanStatus::Scanned, Some(VulnerabilityCounts { high: 1, ..Default::default() })));
        assert!(!h.run_next().await, "nothing else waits");
    }

    #[tokio::test]
    async fn a_failing_scan_says_why_and_never_reads_as_healthy() {
        let h = harness().await;
        *h.scanner.failure.lock().unwrap() = Some(ScanFailure::DatabaseUnavailable);
        h.ask(ScanOrigin::Published).await.unwrap();

        h.run_next().await;

        let state = h.state();
        assert_eq!((state.status, state.failure, state.vulnerabilities), (ScanStatus::Failed, Some(ScanFailure::DatabaseUnavailable), None));
    }

    #[tokio::test]
    async fn the_counts_of_the_last_result_outlive_a_new_scan_and_its_failure() {
        let h = harness().await;
        let counts = VulnerabilityCounts { critical: 3, ..Default::default() };
        h.queue.set_scanned(h.target, counts, OffsetDateTime::now_utc() - time::Duration::hours(1));
        *h.scanner.failure.lock().unwrap() = Some(ScanFailure::TimedOut);

        let pending = h.ask(ScanOrigin::Manual).await.unwrap();
        h.run_next().await;

        assert_eq!((pending.status, pending.vulnerabilities), (ScanStatus::Pending, Some(counts)));
        assert_eq!((h.state().status, h.state().vulnerabilities), (ScanStatus::Failed, Some(counts)));
    }

    #[tokio::test]
    async fn an_artifact_scanned_a_moment_ago_is_not_scanned_again_by_hand() {
        let h = harness().await;
        h.queue.set_scanned(h.target, VulnerabilityCounts::default(), OffsetDateTime::now_utc());
        assert!(matches!(h.ask(ScanOrigin::Manual).await, Err(ApplicationError::DependencyScanRateLimited)));

        h.queue.set_scanned(h.target, VulnerabilityCounts::default(), OffsetDateTime::now_utc() - MANUAL_INTERVAL);
        assert_eq!(h.ask(ScanOrigin::Manual).await.unwrap().status, ScanStatus::Pending);
    }

    #[tokio::test]
    async fn a_failed_scan_can_be_asked_for_again_at_once() {
        let h = harness().await;
        *h.scanner.failure.lock().unwrap() = Some(ScanFailure::TimedOut);
        h.ask(ScanOrigin::Manual).await.unwrap();
        h.run_next().await;

        assert_eq!(h.ask(ScanOrigin::Manual).await.unwrap().status, ScanStatus::Pending);
    }

    #[tokio::test]
    async fn an_image_pushed_again_under_another_tag_is_not_scanned_twice() {
        let h = harness().await;
        h.queue.set_scanned(h.target, VulnerabilityCounts::default(), OffsetDateTime::now_utc() - time::Duration::days(1));
        assert_eq!(h.ask(ScanOrigin::Published).await.unwrap().status, ScanStatus::Scanned);
    }

    #[tokio::test]
    async fn a_scan_of_something_unknown_cannot_be_asked_for() {
        let h = harness().await;
        let unknown_tag = h.request.docker_tag(h.repository_id, &h.image, "nope", ScanOrigin::Manual).await;
        assert!(matches!(unknown_tag, Err(ApplicationError::DockerManifestNotFound)));
        let unknown_package = h.request.npm_version(h.repository_id, &NpmPackageName::parse("nope").unwrap(), &NpmVersion::parse("1.0.0").unwrap(), ScanOrigin::Manual).await;
        assert!(matches!(unknown_package, Err(ApplicationError::NpmPackageNotFound)));
    }

    #[tokio::test]
    async fn a_manifest_deleted_while_its_scan_waited_fails_without_stopping_the_worker() {
        let h = harness().await;
        h.ask(ScanOrigin::Published).await.unwrap();
        h.manifests.manifests.lock().unwrap().clear();

        assert!(h.run_next().await);
        assert_eq!(h.state().failure, Some(ScanFailure::ArtifactUnavailable));
    }

    #[tokio::test]
    async fn a_worker_is_woken_by_a_request_and_gives_its_scan_back_when_told_to_stop() {
        let h = harness().await;
        // A gate without permits holds the scan until the end of the test.
        *h.scanner.slot_gate.lock().unwrap() = Some(Arc::new(tokio::sync::Semaphore::new(0)));
        let (stop, stopped) = watch::channel(false);
        let run = h.run.clone();
        let worker = tokio::spawn(async move { run.run_forever(ScanKind::Docker, stopped).await });
        tokio::time::sleep(Duration::from_millis(50)).await;

        h.ask(ScanOrigin::Published).await.unwrap();
        h.until(ScanStatus::Scanning).await;
        stop.send(true).unwrap();

        tokio::time::timeout(Duration::from_secs(5), worker).await.expect("the worker stops").unwrap();
        assert_eq!(h.state().status, ScanStatus::Pending, "another server, or the next start, takes it");
    }

    fn scheduler(queue: &Arc<FakeScanQueue>, rescan_interval_hours: i32) -> ScheduleRescansUseCase {
        let settings = HashMap::from([(PUBLIC_ORGANIZATION_ID, SystemSettings { rescan_interval_hours, ..SystemSettings::defaults() })]);
        ScheduleRescansUseCase::new(queue.clone(), Arc::new(FakeSystemSettings { settings: Mutex::new(settings) }), Arc::new(ScanWakeup::default()))
    }

    #[tokio::test]
    async fn the_periodic_scan_follows_the_interval_and_says_how_many_were_queued() {
        let queue = Arc::new(FakeScanQueue::new());
        *queue.due.lock().unwrap() = 7;

        assert_eq!(scheduler(&queue, 48).execute().await.unwrap(), 7);

        let (scanned_before, pulled_since, max_waiting) = queue.enqueued.lock().unwrap()[0];
        let age = OffsetDateTime::now_utc() - scanned_before;
        assert!(age >= time::Duration::hours(48) && age < time::Duration::hours(49), "{age}");
        assert_eq!((OffsetDateTime::now_utc() - PULLED_WITHIN).date(), pulled_since);
        assert_eq!(max_waiting, MAX_WAITING_RESCANS);
    }

    #[tokio::test]
    async fn an_interval_of_zero_turns_the_periodic_scan_off() {
        let queue = Arc::new(FakeScanQueue::new());
        *queue.due.lock().unwrap() = 7;

        assert_eq!(scheduler(&queue, 0).execute().await.unwrap(), 0);
        assert!(queue.enqueued.lock().unwrap().is_empty());
    }

    #[test]
    fn a_scan_is_only_called_abandoned_once_its_own_deadline_is_past() {
        assert!(ABANDONED_AFTER > SCAN_DEADLINE);
    }
}
