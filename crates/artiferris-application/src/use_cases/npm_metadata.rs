use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use time::{Duration, OffsetDateTime};
use artiferris_domain::npm_package::{NpmDistTag, NpmPackageName, NpmPackageRepositoryPort, NpmPackageVersion, NpmProvenance, NpmVersion};
use artiferris_domain::npm_remote::RemoteNpmRegistryPort;
use artiferris_domain::package_repository::{PackageRepositoryQueryPort, PackageRepositorySummary};
use serde_json::json;
use uuid::Uuid;

use crate::error::ApplicationError;
use crate::use_cases::group_resolve::resolve_in_group;

const PROXY_METADATA_TTL: Duration = Duration::minutes(5);

pub struct GetNpmPackageMetadataUseCase {
    packages: Arc<dyn NpmPackageRepositoryPort>,
    repositories: Arc<dyn PackageRepositoryQueryPort>,
    remote: Arc<dyn RemoteNpmRegistryPort>,
}

impl GetNpmPackageMetadataUseCase {
    pub fn new(
        packages: Arc<dyn NpmPackageRepositoryPort>,
        repositories: Arc<dyn PackageRepositoryQueryPort>,
        remote: Arc<dyn RemoteNpmRegistryPort>,
    ) -> Self {
        Self { packages, repositories, remote }
    }

    /// Also used for proxy repositories once their cache is refreshed.
    pub async fn execute_hosted(
        &self,
        repository_id: Uuid,
        name: &NpmPackageName,
    ) -> Result<Option<serde_json::Value>, ApplicationError> {
        let Some(package) = self.packages.find_package(repository_id, name).await? else {
            return Ok(None);
        };
        let versions = self.packages.list_versions(package.id).await?;
        if versions.is_empty() {
            return Ok(None);
        }
        let dist_tags = self.packages.list_dist_tags(package.id).await?;
        let provenance_types = self.packages.list_provenance_types(package.id).await?;
        Ok(Some(build_metadata_document(name, versions, &dist_tags, &provenance_types)))
    }

    /// The provenance a version was published with, looked up through the same repositories as `execute`. A proxy has none.
    pub async fn provenance<'a, FAuthorize, FutAuthorize>(
        &'a self,
        repository_id: Uuid,
        name: &'a NpmPackageName,
        version: &'a NpmVersion,
        authorize_member: FAuthorize,
    ) -> Result<Option<NpmProvenance>, ApplicationError>
    where
        FAuthorize: Fn(&PackageRepositorySummary) -> FutAuthorize + Clone + Send + 'a,
        FutAuthorize: std::future::Future<Output = bool> + Send + 'a,
    {
        // `Some(None)` is a member that holds the version without a provenance: it ends the search, or the bundle of
        // another member's namesake would be served for it.
        let found = resolve_in_group(
            &self.repositories,
            repository_id,
            HashSet::new(),
            move |repository_id| async move {
                let Some(package) = self.packages.find_package(repository_id, name).await? else { return Ok(None) };
                if self.packages.find_version(package.id, version).await?.is_none() {
                    return Ok(None);
                }
                Ok(Some(self.packages.find_provenance(package.id, version).await?))
            },
            |_, _| async { Ok(None) },
            || ApplicationError::NpmPackageNotFound,
            authorize_member,
        )
        .await?;
        Ok(found.flatten())
    }

    /// `authorize_member` is the caller's read policy for every group member descended into; the top-level repository
    /// is checked by the caller.
    pub fn execute<'a, FAuthorize, FutAuthorize>(
        &'a self,
        repository_id: Uuid,
        name: &'a NpmPackageName,
        authorize_member: FAuthorize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<serde_json::Value>, ApplicationError>> + Send + 'a>>
    where
        FAuthorize: Fn(&PackageRepositorySummary) -> FutAuthorize + Clone + Send + 'a,
        FutAuthorize: std::future::Future<Output = bool> + Send + 'a,
    {
        resolve_in_group(
            &self.repositories,
            repository_id,
            HashSet::new(),
            move |repository_id| self.execute_hosted(repository_id, name),
            move |repository_id, repo| self.execute_proxy(repository_id, repo, name),
            || ApplicationError::NpmPackageNotFound,
            authorize_member,
        )
    }

    async fn execute_proxy(
        &self,
        repository_id: Uuid,
        repo: PackageRepositorySummary,
        name: &NpmPackageName,
    ) -> Result<Option<serde_json::Value>, ApplicationError> {
        let existing = self.packages.find_package(repository_id, name).await?;
        let stale = match &existing {
            None => true,
            Some(p) => p.metadata_fetched_at.is_none_or(|fetched_at| OffsetDateTime::now_utc() - fetched_at > PROXY_METADATA_TTL),
        };

        if stale {
            let remote_url = repo
                .remote_url
                .as_deref()
                .ok_or_else(|| ApplicationError::InvalidNpmPayload("proxy repository has no remote_url configured".into()))?;
            match self.remote.fetch_metadata(remote_url, name, repo.remote_username.as_deref(), repo.remote_password.as_deref()).await {
                Ok(Some(document)) => {
                    let package_id = match &existing {
                        Some(p) => p.id,
                        None => {
                            let created = artiferris_domain::npm_package::NpmPackage {
                                id: Uuid::new_v4(),
                                package_repository_id: repository_id,
                                name: name.clone(),
                                created_at: OffsetDateTime::now_utc(),
                                updated_at: OffsetDateTime::now_utc(),
                                metadata_fetched_at: None,
                                cached_metadata: None,
                            };
                            self.packages.create_package(&created).await?
                        }
                    };
                    self.packages.set_cached_metadata(package_id, document).await?;
                    self.packages.touch_metadata_fetched_at(package_id, OffsetDateTime::now_utc()).await?;
                }
                // Not found upstream: keep any stale cache rather than invent an entry.
                Ok(None) => {}
                // Remote unreachable: serve the stale cache.
                Err(_e) if existing.is_some() => {}
                Err(e) => return Err(e.into()),
            }
        }

        Ok(self.packages.find_package(repository_id, name).await?.and_then(|p| p.cached_metadata))
    }
}

/// `dist.attestations` is left without its `url`, as `dist` is without its `tarball`: the route knows the address.
fn build_metadata_document(name: &NpmPackageName, versions: Vec<NpmPackageVersion>, dist_tags: &[NpmDistTag], provenance_types: &HashMap<Uuid, String>) -> serde_json::Value {
    let mut versions_doc = serde_json::Map::new();
    for v in versions {
        let mut manifest = v.manifest;
        if let Some(obj) = manifest.as_object_mut() {
            obj.insert("name".to_string(), json!(name.as_str()));
            obj.insert("version".to_string(), json!(v.version.as_str()));
            let mut dist = json!({ "shasum": v.shasum, "integrity": v.integrity });
            if let Some(predicate_type) = provenance_types.get(&v.id) {
                dist["attestations"] = json!({ "provenance": { "predicateType": predicate_type } });
            }
            obj.insert("dist".to_string(), dist);
            if v.deprecated {
                if let Some(message) = &v.deprecated_message {
                    obj.insert("deprecated".to_string(), json!(message));
                }
            }
        }
        versions_doc.insert(v.version.as_str(), manifest);
    }
    let dist_tags_doc: serde_json::Map<String, serde_json::Value> =
        dist_tags.iter().map(|t| (t.tag.clone(), json!(t.version.as_str()))).collect();
    json!({
        "_id": name.as_str(),
        "name": name.as_str(),
        "dist-tags": dist_tags_doc,
        "versions": versions_doc,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::use_cases::npm_test_support::{FakePackages, FakeRemoteRegistry, FakeRepositories};
    use time::OffsetDateTime;
    use artiferris_domain::npm_package::NpmPackageName;
    use artiferris_domain::package_repository::{PackageRepositorySummary, RepositoryFormat, RepositoryType};

    #[tokio::test]
    async fn a_hosted_repository_serves_its_own_published_versions() {
        let packages = Arc::new(FakePackages::new());
        let repository_id = Uuid::new_v4();
        let name = NpmPackageName::parse("left-pad").unwrap();
        let package = artiferris_domain::npm_package::NpmPackage {
            id: Uuid::new_v4(),
            package_repository_id: repository_id,
            name: name.clone(),
            created_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
            metadata_fetched_at: None,
            cached_metadata: None,
        };
        packages.create_package(&package).await.unwrap();
        packages
            .insert_version(&artiferris_domain::npm_package::NpmPackageVersion {
                id: Uuid::new_v4(),
                npm_package_id: package.id,
                version: artiferris_domain::npm_package::NpmVersion::parse("1.0.0").unwrap(),
                manifest: json!({ "name": "left-pad", "version": "1.0.0" }),
                shasum: "abc".to_string(),
                integrity: "sha512-abc".to_string(),
                tarball_storage_key: "left-pad/-/left-pad-1.0.0.tgz".to_string(),
                tarball_size_bytes: 100,
                deprecated: false,
                deprecated_message: None,
                published_by: None,
                published_at: OffsetDateTime::now_utc(),
                origin: artiferris_domain::npm_package::NpmPackageOrigin::Local,
            })
            .await
            .unwrap();

        let use_case = GetNpmPackageMetadataUseCase::new(
            packages,
            Arc::new(FakeRepositories::new()),
            Arc::new(FakeRemoteRegistry::new()),
        );
        let doc = use_case.execute_hosted(repository_id, &name).await.unwrap();
        assert!(doc.is_some());
    }

    #[tokio::test]
    async fn a_deprecated_versions_metadata_document_carries_the_deprecated_field() {
        let packages = Arc::new(FakePackages::new());
        let repository_id = Uuid::new_v4();
        let name = NpmPackageName::parse("left-pad").unwrap();
        let package = artiferris_domain::npm_package::NpmPackage {
            id: Uuid::new_v4(),
            package_repository_id: repository_id,
            name: name.clone(),
            created_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
            metadata_fetched_at: None,
            cached_metadata: None,
        };
        packages.create_package(&package).await.unwrap();
        packages
            .insert_version(&artiferris_domain::npm_package::NpmPackageVersion {
                id: Uuid::new_v4(),
                npm_package_id: package.id,
                version: artiferris_domain::npm_package::NpmVersion::parse("1.0.0").unwrap(),
                manifest: json!({ "name": "left-pad", "version": "1.0.0" }),
                shasum: "abc".to_string(),
                integrity: "sha512-abc".to_string(),
                tarball_storage_key: "left-pad/-/left-pad-1.0.0.tgz".to_string(),
                tarball_size_bytes: 100,
                deprecated: true,
                deprecated_message: Some("use left-pad2 instead".to_string()),
                published_by: None,
                published_at: OffsetDateTime::now_utc(),
                origin: artiferris_domain::npm_package::NpmPackageOrigin::Local,
            })
            .await
            .unwrap();

        let use_case = GetNpmPackageMetadataUseCase::new(
            packages,
            Arc::new(FakeRepositories::new()),
            Arc::new(FakeRemoteRegistry::new()),
        );
        let doc = use_case.execute_hosted(repository_id, &name).await.unwrap().unwrap();
        assert_eq!(doc["versions"]["1.0.0"]["deprecated"], json!("use left-pad2 instead"));
    }

    /// A first proxy fetch that 404s upstream is "not found": no error, no invented entry.
    #[tokio::test]
    async fn a_first_time_proxy_fetch_that_404s_upstream_returns_not_found() {
        let packages = Arc::new(FakePackages::new());
        let repositories = Arc::new(FakeRepositories::new());
        let remote = Arc::new(FakeRemoteRegistry::new());
        *remote.metadata_response.lock().unwrap() = None;

        let repository_id = Uuid::new_v4();
        let name = NpmPackageName::parse("totally-unpublished-pkg").unwrap();
        let repo = PackageRepositorySummary {
            id: repository_id,
            organization_id: Uuid::new_v4(),
            name: "proxy-repo".to_string(),
            format: RepositoryFormat::Npm,
            repo_type: RepositoryType::Proxy,
            remote_url: Some("https://registry.example.com".to_string()),
            remote_username: None,
            remote_password: None,
            quota_bytes: None,
            retention_keep_last_n: None,
            is_public: false,
            group_members: vec![],
        };
        repositories.insert(repo.clone());

        let use_case = GetNpmPackageMetadataUseCase::new(packages.clone(), repositories, remote);

        let result = use_case.execute_proxy(repository_id, repo, &name).await.unwrap();

        assert!(result.is_none(), "a first-time upstream 404 must be Ok(None), not an error or a manufactured document");
        assert!(
            packages.find_package(repository_id, &name).await.unwrap().is_none(),
            "no package entry should be created for something that doesn't exist remotely"
        );
    }

    #[tokio::test]
    async fn a_hosted_repository_without_the_package_returns_none() {
        let use_case = GetNpmPackageMetadataUseCase::new(
            Arc::new(FakePackages::new()),
            Arc::new(FakeRepositories::new()),
            Arc::new(FakeRemoteRegistry::new()),
        );
        let doc = use_case.execute_hosted(Uuid::new_v4(), &NpmPackageName::parse("missing").unwrap()).await.unwrap();
        assert!(doc.is_none());
    }

    #[tokio::test]
    async fn a_group_serves_the_provenance_of_the_member_that_holds_the_version_and_no_other() {
        let packages = Arc::new(FakePackages::new());
        let repositories = Arc::new(FakeRepositories::new());
        let (first, second, group) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        for (id, repo_type, group_members) in [(first, RepositoryType::Hosted, vec![]), (second, RepositoryType::Hosted, vec![]), (group, RepositoryType::Group, vec![first, second])] {
            repositories.insert(PackageRepositorySummary {
                id,
                organization_id: Uuid::new_v4(),
                name: id.to_string(),
                format: RepositoryFormat::Npm,
                repo_type,
                remote_url: None,
                remote_username: None,
                remote_password: None,
                quota_bytes: None,
                retention_keep_last_n: None,
                is_public: false,
                group_members,
            });
        }
        let name = NpmPackageName::parse("left-pad").unwrap();
        let provenance = NpmProvenance { predicate_type: "https://slsa.dev/provenance/v1".to_string(), bundle: json!({ "from": "second" }) };
        // Both members hold 1.0.0, only the second one's has a provenance; only the second one holds 2.0.0.
        for (repository_id, version, provenance) in [(first, "1.0.0", None), (second, "1.0.0", Some(&provenance)), (second, "2.0.0", Some(&provenance))] {
            let package = artiferris_domain::npm_package::NpmPackage {
                id: Uuid::new_v4(),
                package_repository_id: repository_id,
                name: name.clone(),
                created_at: OffsetDateTime::now_utc(),
                updated_at: OffsetDateTime::now_utc(),
                metadata_fetched_at: None,
                cached_metadata: None,
            };
            let version = NpmPackageVersion {
                id: Uuid::new_v4(),
                npm_package_id: package.id,
                version: NpmVersion::parse(version).unwrap(),
                manifest: json!({}),
                shasum: "abc".to_string(),
                integrity: "sha512-abc".to_string(),
                tarball_storage_key: "key".to_string(),
                tarball_size_bytes: 1,
                deprecated: false,
                deprecated_message: None,
                published_by: None,
                published_at: OffsetDateTime::now_utc(),
                origin: artiferris_domain::npm_package::NpmPackageOrigin::Local,
            };
            packages.publish_version(&package, &version, provenance, &[]).await.unwrap();
        }
        let use_case = GetNpmPackageMetadataUseCase::new(packages, repositories, Arc::new(FakeRemoteRegistry::new()));
        let (v1, v2) = (NpmVersion::parse("1.0.0").unwrap(), NpmVersion::parse("2.0.0").unwrap());

        assert_eq!(use_case.provenance(group, &name, &v1, |_| async { true }).await.unwrap(), None, "the group serves the first member's 1.0.0");
        assert_eq!(use_case.provenance(group, &name, &v2, |_| async { true }).await.unwrap(), Some(provenance));
        assert_eq!(use_case.provenance(group, &name, &v2, |_| async { false }).await.unwrap(), None, "a member the caller cannot read stays unreachable");
    }

    /// `timeout` so a regression (removing the visited-set guard) fails fast instead of hanging.
    #[tokio::test]
    async fn a_cyclic_group_configuration_resolves_without_hanging() {
        let repo_a_id = Uuid::new_v4();
        let repo_b_id = Uuid::new_v4();

        let repositories = Arc::new(FakeRepositories::new());
        repositories.insert(PackageRepositorySummary {
            id: repo_a_id,
            organization_id: Uuid::new_v4(),
            name: "group-a".to_string(),
            format: RepositoryFormat::Npm,
            repo_type: RepositoryType::Group,
            remote_url: None,
            remote_username: None,
            remote_password: None,
            quota_bytes: None, retention_keep_last_n: None, is_public: false, group_members: vec![repo_b_id],
        });
        repositories.insert(PackageRepositorySummary {
            id: repo_b_id,
            organization_id: Uuid::new_v4(),
            name: "group-b".to_string(),
            format: RepositoryFormat::Npm,
            repo_type: RepositoryType::Group,
            remote_url: None,
            remote_username: None,
            remote_password: None,
            quota_bytes: None, retention_keep_last_n: None, is_public: false, group_members: vec![repo_a_id],
        });

        let use_case = GetNpmPackageMetadataUseCase::new(
            Arc::new(FakePackages::new()),
            repositories,
            Arc::new(FakeRemoteRegistry::new()),
        );
        let name = NpmPackageName::parse("left-pad").unwrap();

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            use_case.execute(repo_a_id, &name, |_repo: &PackageRepositorySummary| async { true }),
        )
            .await
            .expect("execute() must not hang on a cyclic group configuration");
        assert!(result.unwrap().is_none());
    }

    /// A member rejected by the caller's policy stays unreachable through the group.
    #[tokio::test]
    async fn metadata_from_a_group_skips_a_member_the_caller_is_not_authorized_to_read() {
        let packages = Arc::new(FakePackages::new());
        let repositories = Arc::new(FakeRepositories::new());
        let org = Uuid::new_v4();
        let forbidden_member_id = Uuid::new_v4();
        repositories.insert(PackageRepositorySummary {
            id: forbidden_member_id,
            organization_id: org,
            name: "private-member".to_string(),
            format: RepositoryFormat::Npm,
            repo_type: RepositoryType::Hosted,
            remote_url: None,
            remote_username: None,
            remote_password: None,
            quota_bytes: None,
            retention_keep_last_n: None,
            is_public: false,
            group_members: vec![],
        });
        let group_id = Uuid::new_v4();
        repositories.insert(PackageRepositorySummary {
            id: group_id,
            organization_id: org,
            name: "group".to_string(),
            format: RepositoryFormat::Npm,
            repo_type: RepositoryType::Group,
            remote_url: None,
            remote_username: None,
            remote_password: None,
            quota_bytes: None,
            retention_keep_last_n: None,
            is_public: true,
            group_members: vec![forbidden_member_id],
        });

        let name = NpmPackageName::parse("some-package").unwrap();
        let package = artiferris_domain::npm_package::NpmPackage {
            id: Uuid::new_v4(),
            package_repository_id: forbidden_member_id,
            name: name.clone(),
            created_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
            metadata_fetched_at: None,
            cached_metadata: None,
        };
        packages.create_package(&package).await.unwrap();
        packages
            .insert_version(&artiferris_domain::npm_package::NpmPackageVersion {
                id: Uuid::new_v4(),
                npm_package_id: package.id,
                version: artiferris_domain::npm_package::NpmVersion::parse("1.0.0").unwrap(),
                manifest: json!({ "name": "some-package", "version": "1.0.0" }),
                shasum: "abc".to_string(),
                integrity: "sha512-abc".to_string(),
                tarball_storage_key: "some-package/-/some-package-1.0.0.tgz".to_string(),
                tarball_size_bytes: 100,
                deprecated: false,
                deprecated_message: None,
                published_by: None,
                published_at: OffsetDateTime::now_utc(),
                origin: artiferris_domain::npm_package::NpmPackageOrigin::Local,
            })
            .await
            .unwrap();

        let use_case = GetNpmPackageMetadataUseCase::new(packages, repositories, Arc::new(FakeRemoteRegistry::new()));

        assert!(use_case.execute_hosted(forbidden_member_id, &name).await.unwrap().is_some());

        let result = use_case.execute(group_id, &name, |_repo: &PackageRepositorySummary| async { false }).await.unwrap();

        assert!(result.is_none(), "a member the policy rejects must not be reachable through the group");
    }

    #[tokio::test]
    async fn the_metadata_document_names_each_version_after_its_row_not_its_manifest() {
        let packages = Arc::new(FakePackages::new());
        let repository_id = Uuid::new_v4();
        let name = NpmPackageName::parse("left-pad").unwrap();
        let package = artiferris_domain::npm_package::NpmPackage {
            id: Uuid::new_v4(),
            package_repository_id: repository_id,
            name: name.clone(),
            created_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
            metadata_fetched_at: None,
            cached_metadata: None,
        };
        packages.create_package(&package).await.unwrap();
        packages
            .insert_version(&artiferris_domain::npm_package::NpmPackageVersion {
                id: Uuid::new_v4(),
                npm_package_id: package.id,
                version: artiferris_domain::npm_package::NpmVersion::parse("1.0.0").unwrap(),
                manifest: json!({ "name": "somebody-elses-package", "version": "9.9.9" }),
                shasum: "abc".to_string(),
                integrity: "sha512-abc".to_string(),
                tarball_storage_key: "left-pad/-/left-pad-1.0.0.tgz".to_string(),
                tarball_size_bytes: 100,
                deprecated: false,
                deprecated_message: None,
                published_by: None,
                published_at: OffsetDateTime::now_utc(),
                origin: artiferris_domain::npm_package::NpmPackageOrigin::Local,
            })
            .await
            .unwrap();

        let use_case = GetNpmPackageMetadataUseCase::new(packages, Arc::new(FakeRepositories::new()), Arc::new(FakeRemoteRegistry::new()));
        let doc = use_case.execute_hosted(repository_id, &name).await.unwrap().unwrap();

        assert_eq!(doc["versions"]["1.0.0"]["name"], "left-pad");
        assert_eq!(doc["versions"]["1.0.0"]["version"], "1.0.0");
    }
}
