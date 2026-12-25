use std::sync::Arc;

use time::OffsetDateTime;
use artiferris_domain::artifact_scan::{ScanError, ScanFailure, ScanQueuePort, ScanTarget};
use artiferris_domain::docker_registry::{Digest, DockerImageName, DockerManifest, DockerManifestRepositoryPort, DockerTokenIssuerPort};
use artiferris_domain::docker_scan::{DockerImageScanRepositoryPort, DockerImageScanResult, DockerImageScannerPort};
use artiferris_domain::package_repository::PackageRepositoryQueryPort;
use uuid::Uuid;

use crate::error::ApplicationError;
use crate::use_cases::artifact_scan::ScanReport;

/// Scans one manifest, by digest: a tag may have moved since the scan was asked for. Readers get the saved result
/// through `GetDockerImageScanResultUseCase`, never this one.
pub struct ScanDockerImageUseCase {
    manifests: Arc<dyn DockerManifestRepositoryPort>,
    repositories: Arc<dyn PackageRepositoryQueryPort>,
    token_issuer: Arc<dyn DockerTokenIssuerPort>,
    scanner: Arc<dyn DockerImageScannerPort>,
    results: Arc<dyn DockerImageScanRepositoryPort>,
}

impl ScanDockerImageUseCase {
    pub fn new(
        manifests: Arc<dyn DockerManifestRepositoryPort>,
        repositories: Arc<dyn PackageRepositoryQueryPort>,
        token_issuer: Arc<dyn DockerTokenIssuerPort>,
        scanner: Arc<dyn DockerImageScannerPort>,
        results: Arc<dyn DockerImageScanRepositoryPort>,
    ) -> Self {
        Self { manifests, repositories, token_issuer, scanner, results }
    }

    pub async fn execute(&self, manifest_id: Uuid) -> Result<DockerImageScanResult, ScanError> {
        let gone = || ScanError::new(ScanFailure::ArtifactUnavailable, "the manifest or its repository was deleted before the scan");
        let manifest = self.manifests.find_manifest_by_id(manifest_id).await?.ok_or_else(gone)?;
        let repository = self.repositories.find_by_id(manifest.package_repository_id).await?.ok_or_else(gone)?;
        let (digest, platform) = image_to_scan(&manifest).ok_or_else(|| ScanError::new(ScanFailure::Unsupported, format!("{} is not a Linux container image", manifest.digest.as_str())))?;

        let scope_name = format!("{}/{}", repository.name, manifest.image_name.as_str());
        let mint_token = || self.token_issuer.issue_for_scanner(repository.organization_id, repository.id, &scope_name);
        let report = self.scanner.scan(&repository.name, manifest.image_name.as_str(), digest.as_str(), platform.as_deref(), &mint_token).await?;

        let mut result = DockerImageScanResult {
            id: Uuid::new_v4(),
            docker_manifest_id: manifest.id,
            scanned_at: OffsetDateTime::now_utc(),
            database_updated_at: report.database_updated_at,
            vulnerabilities: report.vulnerabilities,
        };
        result.date_discoveries(self.results.find_latest_for_manifest(manifest.id).await?.as_ref());
        self.results.save(&result).await?;
        Ok(result)
    }
}

/// Never triggers a fresh scan itself.
pub struct GetDockerImageScanResultUseCase {
    manifests: Arc<dyn DockerManifestRepositoryPort>,
    results: Arc<dyn DockerImageScanRepositoryPort>,
    scans: Arc<dyn ScanQueuePort>,
}

impl GetDockerImageScanResultUseCase {
    pub fn new(manifests: Arc<dyn DockerManifestRepositoryPort>, results: Arc<dyn DockerImageScanRepositoryPort>, scans: Arc<dyn ScanQueuePort>) -> Self {
        Self { manifests, results, scans }
    }

    pub async fn execute(&self, repository_id: Uuid, image_name: &DockerImageName, tag: &str) -> Result<ScanReport<DockerImageScanResult>, ApplicationError> {
        let Some(manifest) = self.manifests.find_manifest_by_tag(repository_id, image_name, tag).await? else { return Ok(ScanReport::none()) };
        Ok(ScanReport { scan: self.scans.find(ScanTarget::DockerManifest(manifest.id)).await?, result: self.results.find_latest_for_manifest(manifest.id).await? })
    }
}

/// The digest to scan, and its platform when it was picked from an index. `None` for what is not a container image:
/// signatures, attestations and charts are stored as manifests too.
fn image_to_scan(manifest: &DockerManifest) -> Option<(Digest, Option<String>)> {
    if manifest.media_type.is_index() {
        return pick_linux_member(&manifest.body).map(|(digest, platform)| (digest, Some(platform)));
    }
    holds_an_image(&manifest.body).then(|| (manifest.digest.clone(), None))
}

/// Only says no when the manifest itself does: one that names no media type is left to the scanner.
fn holds_an_image(body: &[u8]) -> bool {
    let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(body) else { return true };
    let config_type = manifest.get("config").and_then(|config| config.get("mediaType")).and_then(|v| v.as_str());
    if config_type.is_some_and(|config| !["application/vnd.docker.container.image.v1+json", "application/vnd.oci.image.config.v1+json", "application/octet-stream"].contains(&config)) {
        return false;
    }
    // A cosign signature keeps an image's config type: only its layers tell.
    let layer_types: Vec<&str> = manifest
        .get("layers")
        .and_then(|layers| layers.as_array())
        .map(|layers| layers.iter().filter_map(|layer| layer.get("mediaType").and_then(|v| v.as_str())).collect())
        .unwrap_or_default();
    layer_types.is_empty() || layer_types.iter().any(|layer| layer.starts_with("application/vnd.docker.image.rootfs.") || layer.starts_with("application/vnd.oci.image.layer."))
}

/// Skips members missing a platform (e.g. attestation manifests) rather than erroring.
fn pick_linux_member(index_body: &[u8]) -> Option<(Digest, String)> {
    let value: serde_json::Value = serde_json::from_slice(index_body).ok()?;
    let members = value.get("manifests")?.as_array()?;
    for member in members {
        let Some(platform) = member.get("platform") else { continue };
        let Some(os) = platform.get("os").and_then(|v| v.as_str()) else { continue };
        if os != "linux" {
            continue;
        }
        let Some(arch) = platform.get("architecture").and_then(|v| v.as_str()) else { continue };
        let Some(digest_str) = member.get("digest").and_then(|v| v.as_str()) else { continue };
        let Ok(digest) = Digest::parse(digest_str) else { continue };
        return Some((digest, format!("{os}/{arch}")));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::use_cases::artifact_scan_test_support::FakeScanQueue;
    use crate::use_cases::docker_test_support::{FakeDockerImageScanResults, FakeDockerImageScanner, FakeDockerManifestRepository, FakeDockerTokenIssuer, FakeRepositories};
    use artiferris_domain::docker_registry::{DockerManifest, DockerMediaType};
    use artiferris_domain::docker_scan::DockerVulnerability;
    use artiferris_domain::package_repository::{PackageRepositorySummary, RepositoryFormat, RepositoryType};

    fn sample_vulnerability() -> DockerVulnerability {
        DockerVulnerability {
            id: "CVE-2022-4450".to_string(),
            package_name: "libcrypto1.1".to_string(),
            installed_version: "1.1.1n-r0".to_string(),
            fixed_version: Some("1.1.1t-r0".to_string()),
            severity: "HIGH".to_string(),
            title: Some("openssl: double free after calling PEM_read_bio_ex".to_string()),
            primary_url: Some("https://avd.aquasec.com/nvd/cve-2022-4450".to_string()),
            discovered_at: None,
        }
    }

    struct Harness {
        manifests: Arc<FakeDockerManifestRepository>,
        repositories: Arc<FakeRepositories>,
        token_issuer: Arc<FakeDockerTokenIssuer>,
        scanner: Arc<FakeDockerImageScanner>,
        results: Arc<FakeDockerImageScanResults>,
        repository_id: Uuid,
        image_name: DockerImageName,
    }

    impl Harness {
        fn new(vulnerabilities: Vec<DockerVulnerability>) -> Self {
            let repository_id = Uuid::new_v4();
            let repositories = Arc::new(FakeRepositories::new());
            repositories.insert(PackageRepositorySummary {
                id: repository_id,
                organization_id: Uuid::new_v4(),
                name: "myrepo".to_string(),
                format: RepositoryFormat::Docker,
                repo_type: RepositoryType::Hosted,
                remote_url: None,
                remote_username: None,
                remote_password: None,
                quota_bytes: None, retention_keep_last_n: None, is_public: false, group_members: vec![],
            });
            Self {
                manifests: Arc::new(FakeDockerManifestRepository::new()),
                repositories,
                token_issuer: Arc::new(FakeDockerTokenIssuer::new()),
                scanner: Arc::new(FakeDockerImageScanner::new(vulnerabilities)),
                results: Arc::new(FakeDockerImageScanResults::new()),
                repository_id,
                image_name: DockerImageName::parse("myimage").unwrap(),
            }
        }

        fn seed_manifest(&self, media_type: DockerMediaType, body: &[u8], tag: &str) -> Uuid {
            let manifest_id = Uuid::new_v4();
            let manifest = DockerManifest {
                id: manifest_id,
                package_repository_id: self.repository_id,
                image_name: self.image_name.clone(),
                digest: Digest::of(body),
                media_type,
                body: body.to_vec(),
                created_at: OffsetDateTime::now_utc(),
            };
            self.manifests.manifests.lock().unwrap().insert(manifest_id, manifest);
            self.manifests.tags.lock().unwrap().insert((self.repository_id, self.image_name.as_str().to_string(), tag.to_string()), manifest_id);
            manifest_id
        }

        fn use_case(&self) -> ScanDockerImageUseCase {
            ScanDockerImageUseCase::new(self.manifests.clone(), self.repositories.clone(), self.token_issuer.clone(), self.scanner.clone(), self.results.clone())
        }
    }

    #[tokio::test]
    async fn a_single_platform_manifest_is_scanned_by_digest_with_a_token_for_its_repository_only() {
        let h = Harness::new(vec![sample_vulnerability()]);
        let manifest_id = h.seed_manifest(DockerMediaType::DockerV2Manifest, b"{}", "latest");

        let result = h.use_case().execute(manifest_id).await.unwrap();

        assert_eq!(result.docker_manifest_id, manifest_id);
        assert_eq!(result.vulnerabilities, vec![sample_vulnerability()]);
        assert_eq!(h.results.saved.lock().unwrap().len(), 1);
        let call = h.scanner.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(call, ("myrepo".to_string(), "myimage".to_string(), Digest::of(b"{}").as_str().to_string(), None, "fake-registry-token".to_string()));
        let issued = h.token_issuer.issued_for_scanner.lock().unwrap().clone();
        assert_eq!(issued.iter().map(|(_, repository, name)| (*repository, name.as_str())).collect::<Vec<_>>(), vec![(h.repository_id, "myrepo/myimage")]);
        assert!(h.token_issuer.issued.lock().unwrap().is_empty(), "no user is impersonated");
    }

    #[tokio::test]
    async fn a_scan_waiting_for_a_slot_gets_its_registry_token_when_it_starts_not_before() {
        let h = Harness::new(vec![]);
        let manifest_id = h.seed_manifest(DockerMediaType::DockerV2Manifest, b"{}", "latest");
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        *h.scanner.slot_gate.lock().unwrap() = Some(gate.clone());
        let use_case = h.use_case();
        let scan = tokio::spawn(async move { use_case.execute(manifest_id).await });

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(h.token_issuer.issued_for_scanner.lock().unwrap().is_empty(), "the scan is still queued, so no token may have been minted yet");

        gate.add_permits(1);
        scan.await.unwrap().unwrap();
        assert_eq!(h.token_issuer.issued_for_scanner.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn scans_the_first_linux_member_of_a_manifest_list_by_digest() {
        let h = Harness::new(vec![]);
        let member_digest = Digest::of(b"linux-arm64-manifest-bytes");
        let unknown_digest = Digest::of(b"attestation-manifest-bytes");
        let index_body = serde_json::json!({
            "manifests": [
                { "digest": unknown_digest.as_str(), "platform": { "architecture": "unknown", "os": "unknown" } },
                { "digest": member_digest.as_str(), "platform": { "architecture": "arm64", "os": "linux" } },
            ]
        });
        let manifest_id = h.seed_manifest(DockerMediaType::OciIndex, index_body.to_string().as_bytes(), "latest");

        h.use_case().execute(manifest_id).await.unwrap();

        let (_, _, reference, platform, _) = h.scanner.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(reference, member_digest.as_str());
        assert_eq!(platform, Some("linux/arm64".to_string()));
    }

    #[tokio::test]
    async fn what_is_not_a_linux_image_is_reported_as_unsupported_without_calling_the_scanner() {
        let image_config = "application/vnd.oci.image.config.v1+json";
        for (what, media_type, body) in [
            ("a chart", DockerMediaType::OciManifest, serde_json::json!({ "config": { "mediaType": "application/vnd.cncf.helm.config.v1+json" }, "layers": [] })),
            (
                "a signature",
                DockerMediaType::OciManifest,
                serde_json::json!({ "config": { "mediaType": image_config }, "layers": [{ "mediaType": "application/vnd.dev.cosign.simplesigning.v1+json" }] }),
            ),
            ("a Windows image", DockerMediaType::OciIndex, serde_json::json!({ "manifests": [{ "digest": Digest::of(b"w").as_str(), "platform": { "architecture": "amd64", "os": "windows" } }] })),
        ] {
            let h = Harness::new(vec![]);
            let manifest_id = h.seed_manifest(media_type, body.to_string().as_bytes(), "latest");

            let error = h.use_case().execute(manifest_id).await.unwrap_err();

            assert_eq!(error.failure, ScanFailure::Unsupported, "{what}");
            assert!(h.scanner.last_call.lock().unwrap().is_none(), "{what}");
        }
    }

    #[test]
    fn an_ordinary_image_is_recognised_whatever_built_it() {
        for (config, layer) in [
            ("application/vnd.docker.container.image.v1+json", "application/vnd.docker.image.rootfs.diff.tar.gzip"),
            ("application/vnd.oci.image.config.v1+json", "application/vnd.oci.image.layer.v1.tar+zstd"),
        ] {
            let body = serde_json::json!({ "config": { "mediaType": config }, "layers": [{ "mediaType": layer }] });
            assert!(holds_an_image(body.to_string().as_bytes()), "{config}");
        }
    }

    #[tokio::test]
    async fn a_failed_scan_saves_nothing_that_could_read_as_healthy() {
        let h = Harness::new(vec![]);
        let manifest_id = h.seed_manifest(DockerMediaType::DockerV2Manifest, b"{}", "latest");
        *h.scanner.failure.lock().unwrap() = Some(ScanFailure::DatabaseUnavailable);

        let error = h.use_case().execute(manifest_id).await.unwrap_err();

        assert_eq!(error.failure, ScanFailure::DatabaseUnavailable);
        assert!(h.results.saved.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_manifest_deleted_before_its_scan_is_reported_as_gone() {
        let h = Harness::new(vec![]);
        let error = h.use_case().execute(Uuid::new_v4()).await.unwrap_err();
        assert_eq!(error.failure, ScanFailure::ArtifactUnavailable);
    }

    #[tokio::test]
    async fn the_report_of_a_tag_holds_its_state_and_its_last_result() {
        let h = Harness::new(vec![sample_vulnerability()]);
        let manifest_id = h.seed_manifest(DockerMediaType::DockerV2Manifest, b"{}", "latest");
        let scans = Arc::new(FakeScanQueue::new());
        let use_case = GetDockerImageScanResultUseCase::new(h.manifests.clone(), h.results.clone(), scans.clone());

        let before = use_case.execute(h.repository_id, &h.image_name, "latest").await.unwrap();
        assert!(before.scan.is_none() && before.result.is_none(), "never scanned");

        h.use_case().execute(manifest_id).await.unwrap();
        scans.request(ScanTarget::DockerManifest(manifest_id), artiferris_domain::artifact_scan::ScanOrigin::Manual).await.unwrap();
        let after = use_case.execute(h.repository_id, &h.image_name, "latest").await.unwrap();

        assert_eq!(after.scan.unwrap().status, artiferris_domain::artifact_scan::ScanStatus::Pending);
        assert_eq!(after.result.unwrap().vulnerabilities.len(), 1, "the old result stays readable while a new scan waits");
    }
}
