use async_trait::async_trait;
use artiferris_domain::artifact_scan::{ArtifactScan, ScanClaim, ScanFailure, ScanKind, ScanOrigin, ScanQueuePort, ScanStatus, ScanTarget, VulnerabilityCounts};
use artiferris_domain::error::DomainError;
use sqlx::PgPool;
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::error_ext::InfraErr;

/// A scan whose server went away is tried once more. A second loss means the scan itself may be what stops the server.
const MAX_ATTEMPTS: i32 = 2;

pub struct PostgresScanQueue {
    pool: PgPool,
}

impl PostgresScanQueue {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const COLUMNS: &str = "npm_package_version_id, docker_manifest_id, status, requested_at, started_at, finished_at, failure_reason, critical, high, medium, low";

#[derive(sqlx::FromRow)]
struct ScanRow {
    npm_package_version_id: Option<Uuid>,
    docker_manifest_id: Option<Uuid>,
    status: String,
    requested_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
    failure_reason: Option<String>,
    critical: Option<i64>,
    high: Option<i64>,
    medium: Option<i64>,
    low: Option<i64>,
}

impl ScanRow {
    fn into_domain(self) -> Result<ArtifactScan, DomainError> {
        let vulnerabilities = match (self.critical, self.high, self.medium, self.low) {
            (Some(critical), Some(high), Some(medium), Some(low)) => Some(VulnerabilityCounts { critical, high, medium, low }),
            _ => None,
        };
        Ok(ArtifactScan {
            target: target(self.npm_package_version_id, self.docker_manifest_id)?,
            status: ScanStatus::parse(&self.status)?,
            requested_at: self.requested_at,
            started_at: self.started_at,
            finished_at: self.finished_at,
            failure: self.failure_reason.as_deref().map(ScanFailure::parse),
            vulnerabilities,
        })
    }
}

fn target(npm_package_version_id: Option<Uuid>, docker_manifest_id: Option<Uuid>) -> Result<ScanTarget, DomainError> {
    npm_package_version_id
        .map(ScanTarget::NpmVersion)
        .or(docker_manifest_id.map(ScanTarget::DockerManifest))
        .ok_or_else(|| DomainError::Infrastructure("a scan row without an artifact".to_string()))
}

/// The npm version and the Docker manifest columns, one of which is NULL.
fn ids(target: ScanTarget) -> (Option<Uuid>, Option<Uuid>) {
    match target {
        ScanTarget::NpmVersion(id) => (Some(id), None),
        ScanTarget::DockerManifest(id) => (None, Some(id)),
    }
}

fn split(targets: &[ScanTarget]) -> (Vec<Uuid>, Vec<Uuid>) {
    let (mut npm, mut docker) = (Vec::new(), Vec::new());
    for target in targets {
        match target {
            ScanTarget::NpmVersion(id) => npm.push(*id),
            ScanTarget::DockerManifest(id) => docker.push(*id),
        }
    }
    (npm, docker)
}

const REQUEUE: &str = "status = 'pending', origin = EXCLUDED.origin, requested_at = EXCLUDED.requested_at, started_at = NULL, finished_at = NULL, failure_reason = NULL, attempts = 0, claim_id = NULL";

/// npm versions published here that a dist-tag names or that were pulled lately. Versions cached from an upstream are
/// left out: nobody here can fix them, and there can be a great many.
const DUE_NPM: &str = "
    SELECT v.id, v.published_at AS created_at, s.finished_at
    FROM npm_package_versions v
    JOIN npm_packages p ON p.id = v.npm_package_id
    JOIN package_repository_projections r ON r.id = p.package_repository_id AND r.deleted_at IS NULL AND r.repo_type = 'hosted'
    LEFT JOIN artifact_scans s ON s.npm_package_version_id = v.id
    WHERE v.origin = 'local'
      AND (EXISTS (SELECT 1 FROM npm_dist_tags t WHERE t.npm_package_id = v.npm_package_id AND t.version = v.version)
           OR EXISTS (SELECT 1 FROM npm_version_pulls u WHERE u.npm_package_version_id = v.id AND u.last_pulled_on >= $2))";

/// Images pushed here that a tag names or that were pulled lately. The members of a multi-architecture image are
/// covered by the scan of that image.
const DUE_DOCKER: &str = "
    SELECT m.id, m.created_at, s.finished_at
    FROM docker_manifests m
    JOIN package_repository_projections r ON r.id = m.package_repository_id AND r.deleted_at IS NULL AND r.repo_type = 'hosted'
    LEFT JOIN artifact_scans s ON s.docker_manifest_id = m.id
    WHERE (EXISTS (SELECT 1 FROM docker_tags t WHERE t.manifest_id = m.id)
           OR (EXISTS (SELECT 1 FROM docker_manifest_pulls u WHERE u.docker_manifest_id = m.id AND u.last_pulled_on >= $2)
               AND NOT EXISTS (SELECT 1 FROM docker_manifest_list_members l
                               JOIN docker_manifests i ON i.id = l.list_manifest_id
                               WHERE l.member_digest = m.digest AND i.package_repository_id = m.package_repository_id AND i.image_name = m.image_name)))";

#[async_trait]
impl ScanQueuePort for PostgresScanQueue {
    async fn request(&self, target: ScanTarget, origin: ScanOrigin) -> Result<ArtifactScan, DomainError> {
        let (npm, docker) = ids(target);
        let conflict = if npm.is_some() { "npm_package_version_id" } else { "docker_manifest_id" };
        // A periodic scan still waiting moves ahead of the others once someone asks for it.
        let sql = format!(
            "INSERT INTO artifact_scans (id, npm_package_version_id, docker_manifest_id, status, origin, requested_at)
             VALUES ($1, $2, $3, 'pending', $4, now())
             ON CONFLICT ({conflict}) DO UPDATE SET {REQUEUE}
             WHERE artifact_scans.status IN ('scanned', 'failed') OR (artifact_scans.status = 'pending' AND artifact_scans.origin = 'periodic')"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(Uuid::new_v4()).bind(npm).bind(docker).bind(origin.as_str()).execute(&self.pool).await.infra_err()?;
        self.find(target).await?.ok_or_else(|| DomainError::Infrastructure("the artifact went away while its scan was queued".to_string()))
    }

    async fn find(&self, target: ScanTarget) -> Result<Option<ArtifactScan>, DomainError> {
        Ok(self.find_many(&[target]).await?.pop())
    }

    async fn find_many(&self, targets: &[ScanTarget]) -> Result<Vec<ArtifactScan>, DomainError> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let (npm, docker) = split(targets);
        let sql = format!("SELECT {COLUMNS} FROM artifact_scans WHERE npm_package_version_id = ANY($1) OR docker_manifest_id = ANY($2)");
        let rows: Vec<ScanRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql)).bind(npm).bind(docker).fetch_all(&self.pool).await.infra_err()?;
        rows.into_iter().map(ScanRow::into_domain).collect()
    }

    async fn claim(&self, kind: ScanKind) -> Result<Option<ScanClaim>, DomainError> {
        let id = Uuid::new_v4();
        let row: Option<(Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
            "UPDATE artifact_scans SET status = 'scanning', started_at = now(), claim_id = $1, attempts = attempts + 1
             WHERE id = (
                 SELECT id FROM artifact_scans
                 WHERE status = 'pending' AND (npm_package_version_id IS NOT NULL) = $2
                 ORDER BY (origin = 'periodic'), requested_at, id
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED
             )
             RETURNING npm_package_version_id, docker_manifest_id",
        )
        .bind(id)
        .bind(kind == ScanKind::Npm)
        .fetch_optional(&self.pool)
        .await
        .infra_err()?;
        row.map(|(npm, docker)| Ok(ScanClaim { id, target: target(npm, docker)? })).transpose()
    }

    async fn finish(&self, claim: &ScanClaim, outcome: Result<VulnerabilityCounts, ScanFailure>) -> Result<(), DomainError> {
        let query = match outcome {
            Ok(counts) => sqlx::query(
                "UPDATE artifact_scans SET status = 'scanned', finished_at = now(), claim_id = NULL, critical = $2, high = $3, medium = $4, low = $5 WHERE claim_id = $1",
            )
            .bind(claim.id)
            .bind(counts.critical)
            .bind(counts.high)
            .bind(counts.medium)
            .bind(counts.low),
            Err(failure) => sqlx::query("UPDATE artifact_scans SET status = 'failed', finished_at = now(), claim_id = NULL, failure_reason = $2 WHERE claim_id = $1")
                .bind(claim.id)
                .bind(failure.as_str()),
        };
        query.execute(&self.pool).await.infra_err()?;
        Ok(())
    }

    async fn release(&self, claim: &ScanClaim) -> Result<(), DomainError> {
        sqlx::query("UPDATE artifact_scans SET status = 'pending', started_at = NULL, claim_id = NULL, attempts = attempts - 1 WHERE claim_id = $1")
            .bind(claim.id)
            .execute(&self.pool)
            .await
            .infra_err()?;
        Ok(())
    }

    async fn recover_abandoned(&self, started_before: OffsetDateTime) -> Result<u64, DomainError> {
        let done = sqlx::query(
            "UPDATE artifact_scans SET
                 claim_id = NULL,
                 status = CASE WHEN attempts < $2 THEN 'pending' ELSE 'failed' END,
                 started_at = CASE WHEN attempts < $2 THEN NULL ELSE started_at END,
                 finished_at = CASE WHEN attempts < $2 THEN NULL ELSE now() END,
                 failure_reason = CASE WHEN attempts < $2 THEN NULL ELSE $3 END
             WHERE status = 'scanning' AND started_at < $1",
        )
        .bind(started_before)
        .bind(MAX_ATTEMPTS)
        .bind(ScanFailure::Interrupted.as_str())
        .execute(&self.pool)
        .await
        .infra_err()?;
        Ok(done.rows_affected())
    }

    async fn enqueue_due(&self, scanned_before: OffsetDateTime, pulled_since: Date, max_waiting: i64) -> Result<u64, DomainError> {
        let mut queued = 0;
        for (column, due) in [("npm_package_version_id", DUE_NPM), ("docker_manifest_id", DUE_DOCKER)] {
            let sql = format!(
                "INSERT INTO artifact_scans (id, {column}, status, origin, requested_at)
                 SELECT gen_random_uuid(), due.id, 'pending', 'periodic', now() FROM (
                     {due}
                       AND (s.id IS NULL OR (s.status IN ('scanned', 'failed') AND s.finished_at < $1 AND s.failure_reason IS DISTINCT FROM $4))
                     ORDER BY s.finished_at ASC NULLS FIRST, 2 DESC
                     LIMIT greatest(0, $3 - (SELECT count(*) FROM artifact_scans WHERE status = 'pending' AND origin = 'periodic' AND {column} IS NOT NULL))
                 ) due
                 ON CONFLICT ({column}) DO UPDATE SET {REQUEUE} WHERE artifact_scans.status IN ('scanned', 'failed')"
            );
            queued += sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(scanned_before)
                .bind(pulled_since)
                .bind(max_waiting)
                .bind(ScanFailure::Unsupported.as_str())
                .execute(&self.pool)
                .await
                .infra_err()?
                .rows_affected();
        }
        Ok(queued)
    }

    async fn record_pulls(&self, targets: &[ScanTarget], day: Date) -> Result<(), DomainError> {
        let (npm, docker) = split(targets);
        for (table, column, artifacts, ids) in [
            ("npm_version_pulls", "npm_package_version_id", "npm_package_versions", npm),
            ("docker_manifest_pulls", "docker_manifest_id", "docker_manifests", docker),
        ] {
            if ids.is_empty() {
                continue;
            }
            let sql = format!(
                "INSERT INTO {table} ({column}, last_pulled_on) SELECT a.id, $2 FROM {artifacts} a WHERE a.id = ANY($1)
                 ON CONFLICT ({column}) DO UPDATE SET last_pulled_on = greatest({table}.last_pulled_on, EXCLUDED.last_pulled_on)"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql)).bind(ids).bind(day).execute(&self.pool).await.infra_err()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use artiferris_domain::organization::PUBLIC_ORGANIZATION_ID;
    use time::Duration;

    use super::*;

    const COUNTS: VulnerabilityCounts = VulnerabilityCounts { critical: 1, high: 2, medium: 3, low: 4 };

    async fn repository(pool: &PgPool, format: &str, repo_type: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO package_repository_projections (id, organization_id, name, format, repo_type, version, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, 1, now(), now())")
            .bind(id)
            .bind(PUBLIC_ORGANIZATION_ID)
            .bind(format!("repo-{id}"))
            .bind(format)
            .bind(repo_type)
            .execute(pool)
            .await
            .unwrap();
        id
    }

    async fn npm_version(pool: &PgPool, repository_id: Uuid, name: &str, version: &str, origin: &str, dist_tag: Option<&str>) -> ScanTarget {
        let package_id: Uuid = sqlx::query_scalar(
            "INSERT INTO npm_packages (id, package_repository_id, name) VALUES (gen_random_uuid(), $1, $2) ON CONFLICT (package_repository_id, name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
        )
        .bind(repository_id)
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap();
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO npm_package_versions (id, npm_package_id, version, manifest, shasum, integrity, tarball_storage_key, tarball_size_bytes, origin) VALUES ($1, $2, $3, '{}', 's', 'i', 'k', 1, $4)")
            .bind(id)
            .bind(package_id)
            .bind(version)
            .bind(origin)
            .execute(pool)
            .await
            .unwrap();
        if let Some(tag) = dist_tag {
            sqlx::query("INSERT INTO npm_dist_tags (npm_package_id, tag, version) VALUES ($1, $2, $3)").bind(package_id).bind(tag).bind(version).execute(pool).await.unwrap();
        }
        ScanTarget::NpmVersion(id)
    }

    async fn manifest(pool: &PgPool, repository_id: Uuid, digest: &str, tag: Option<&str>) -> ScanTarget {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO docker_manifests (id, package_repository_id, image_name, digest, media_type, body, created_at) VALUES ($1, $2, 'app', $3, 'application/vnd.oci.image.manifest.v1+json', '{}', now())")
            .bind(id)
            .bind(repository_id)
            .bind(digest)
            .execute(pool)
            .await
            .unwrap();
        if let Some(tag) = tag {
            sqlx::query("INSERT INTO docker_tags (package_repository_id, image_name, tag, manifest_id) VALUES ($1, 'app', $2, $3)").bind(repository_id).bind(tag).bind(id).execute(pool).await.unwrap();
        }
        ScanTarget::DockerManifest(id)
    }

    /// One npm version tagged `latest` in a hosted repository.
    async fn queue_with_one_version(pool: &PgPool) -> (PostgresScanQueue, ScanTarget) {
        let repository_id = repository(pool, "npm", "hosted").await;
        (PostgresScanQueue::new(pool.clone()), npm_version(pool, repository_id, "a", "1.0.0", "local", Some("latest")).await)
    }

    async fn age_scan(pool: &PgPool, target: ScanTarget, column: &str, by: Duration) {
        let (npm, docker) = ids(target);
        sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE artifact_scans SET {column} = now() - $3 WHERE npm_package_version_id = $1 OR docker_manifest_id = $2")))
            .bind(npm)
            .bind(docker)
            .bind(by)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn waiting(queue: &PostgresScanQueue, targets: &[ScanTarget]) -> Vec<bool> {
        let mut found = Vec::new();
        for target in targets {
            found.push(queue.find(*target).await.unwrap().is_some_and(|scan| scan.status == ScanStatus::Pending));
        }
        found
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    #[sqlx::test]
    async fn a_scan_goes_through_its_states_and_keeps_its_last_counts(pool: PgPool) {
        let (queue, target) = queue_with_one_version(&pool).await;
        assert_eq!(queue.find(target).await.unwrap(), None);

        assert_eq!(queue.request(target, ScanOrigin::Published).await.unwrap().status, ScanStatus::Pending);
        assert_eq!(queue.claim(ScanKind::Docker).await.unwrap(), None, "a Docker worker leaves npm scans alone");
        let claim = queue.claim(ScanKind::Npm).await.unwrap().unwrap();
        assert_eq!(claim.target, target);
        let scanning = queue.find(target).await.unwrap().unwrap();
        assert!(scanning.status == ScanStatus::Scanning && scanning.started_at.is_some() && scanning.vulnerabilities.is_none());

        queue.finish(&claim, Ok(COUNTS)).await.unwrap();
        let scanned = queue.find(target).await.unwrap().unwrap();
        assert!(scanned.status == ScanStatus::Scanned && scanned.finished_at.is_some());
        assert_eq!(scanned.vulnerabilities, Some(COUNTS));

        queue.request(target, ScanOrigin::Manual).await.unwrap();
        let claim = queue.claim(ScanKind::Npm).await.unwrap().unwrap();
        queue.finish(&claim, Err(ScanFailure::TimedOut)).await.unwrap();
        let failed = queue.find(target).await.unwrap().unwrap();
        assert_eq!((failed.status, failed.failure, failed.vulnerabilities), (ScanStatus::Failed, Some(ScanFailure::TimedOut), Some(COUNTS)));

        assert_eq!(queue.request(target, ScanOrigin::Manual).await.unwrap().failure, None, "a new request forgets the failure");
    }

    #[sqlx::test]
    async fn an_artifact_is_never_queued_twice(pool: PgPool) {
        let (queue, target) = queue_with_one_version(&pool).await;
        let first = queue.request(target, ScanOrigin::Published).await.unwrap();
        assert_eq!(queue.request(target, ScanOrigin::Manual).await.unwrap(), first);

        queue.claim(ScanKind::Npm).await.unwrap().unwrap();
        assert_eq!(queue.request(target, ScanOrigin::Manual).await.unwrap().status, ScanStatus::Scanning, "a scan under way is not started over");
        assert_eq!(queue.claim(ScanKind::Npm).await.unwrap(), None);
    }

    #[sqlx::test]
    async fn concurrent_workers_never_take_the_same_scan(pool: PgPool) {
        let repository_id = repository(&pool, "npm", "hosted").await;
        let queue = PostgresScanQueue::new(pool.clone());
        for i in 0..20 {
            let target = npm_version(&pool, repository_id, "a", &format!("1.0.{i}"), "local", None).await;
            queue.request(target, ScanOrigin::Published).await.unwrap();
        }

        let claims = futures_util::future::join_all((0..30).map(|_| queue.claim(ScanKind::Npm))).await;

        let taken: Vec<ScanTarget> = claims.into_iter().filter_map(|claim| claim.unwrap()).map(|claim| claim.target).collect();
        let distinct: std::collections::HashSet<ScanTarget> = taken.iter().copied().collect();
        assert_eq!(distinct.len(), taken.len());
        let mut left = 0;
        while queue.claim(ScanKind::Npm).await.unwrap().is_some() {
            left += 1;
        }
        assert_eq!(taken.len() + left, 20);
    }

    #[sqlx::test]
    async fn a_periodic_scan_lets_the_others_go_first_until_someone_asks_for_it(pool: PgPool) {
        let repository_id = repository(&pool, "npm", "hosted").await;
        let queue = PostgresScanQueue::new(pool.clone());
        let old = npm_version(&pool, repository_id, "old", "1.0.0", "local", Some("latest")).await;
        assert_eq!(queue.enqueue_due(now(), now().date(), 10).await.unwrap(), 1);
        let new = npm_version(&pool, repository_id, "new", "1.0.0", "local", Some("latest")).await;
        queue.request(new, ScanOrigin::Published).await.unwrap();

        let first = queue.claim(ScanKind::Npm).await.unwrap().unwrap();
        assert_eq!(first.target, new);
        queue.release(&first).await.unwrap();

        queue.request(old, ScanOrigin::Manual).await.unwrap();
        age_scan(&pool, old, "requested_at", Duration::hours(1)).await;
        assert_eq!(queue.claim(ScanKind::Npm).await.unwrap().unwrap().target, old);
    }

    #[sqlx::test]
    async fn a_scan_interrupted_by_a_restart_is_resumed_once_then_fails(pool: PgPool) {
        let (queue, target) = queue_with_one_version(&pool).await;
        queue.request(target, ScanOrigin::Published).await.unwrap();
        let lost = queue.claim(ScanKind::Npm).await.unwrap().unwrap();
        assert_eq!(queue.recover_abandoned(now() - Duration::minutes(20)).await.unwrap(), 0, "it has only just started");

        age_scan(&pool, target, "started_at", Duration::hours(1)).await;
        assert_eq!(queue.recover_abandoned(now() - Duration::minutes(20)).await.unwrap(), 1);
        assert_eq!(queue.find(target).await.unwrap().unwrap().status, ScanStatus::Pending);
        queue.finish(&lost, Ok(COUNTS)).await.unwrap();
        assert_eq!(queue.find(target).await.unwrap().unwrap().status, ScanStatus::Pending, "a worker that lost its turn cannot write the outcome");

        queue.claim(ScanKind::Npm).await.unwrap().unwrap();
        age_scan(&pool, target, "started_at", Duration::hours(1)).await;
        queue.recover_abandoned(now() - Duration::minutes(20)).await.unwrap();
        let scan = queue.find(target).await.unwrap().unwrap();
        assert_eq!((scan.status, scan.failure), (ScanStatus::Failed, Some(ScanFailure::Interrupted)));
    }

    #[sqlx::test]
    async fn a_scan_given_back_by_a_stopping_server_does_not_count_as_a_try(pool: PgPool) {
        let (queue, target) = queue_with_one_version(&pool).await;
        queue.request(target, ScanOrigin::Published).await.unwrap();
        for _ in 0..5 {
            let claim = queue.claim(ScanKind::Npm).await.unwrap().unwrap();
            queue.release(&claim).await.unwrap();
        }
        queue.claim(ScanKind::Npm).await.unwrap().unwrap();
        age_scan(&pool, target, "started_at", Duration::hours(1)).await;

        queue.recover_abandoned(now() - Duration::minutes(20)).await.unwrap();

        assert_eq!(queue.find(target).await.unwrap().unwrap().status, ScanStatus::Pending);
    }

    #[sqlx::test]
    async fn the_periodic_scan_takes_what_is_tagged_or_still_pulled_and_nothing_else(pool: PgPool) {
        let (npm, npm_proxy, docker, deleted) = (repository(&pool, "npm", "hosted").await, repository(&pool, "npm", "proxy").await, repository(&pool, "docker", "hosted").await, repository(&pool, "docker", "hosted").await);
        sqlx::query("UPDATE package_repository_projections SET deleted_at = now() WHERE id = $1").bind(deleted).execute(&pool).await.unwrap();
        let queue = PostgresScanQueue::new(pool.clone());
        let tagged = npm_version(&pool, npm, "a", "2.0.0", "local", Some("latest")).await;
        let pulled = npm_version(&pool, npm, "a", "1.0.0", "local", None).await;
        let forgotten = npm_version(&pool, npm, "a", "0.1.0", "local", None).await;
        let cached = npm_version(&pool, npm_proxy, "b", "1.0.0", "proxy_cache", Some("latest")).await;
        let tagged_image = manifest(&pool, docker, "sha256:aa", Some("latest")).await;
        let pulled_image = manifest(&pool, docker, "sha256:bb", None).await;
        let pulled_member = manifest(&pool, docker, "sha256:cc", None).await;
        let forgotten_image = manifest(&pool, docker, "sha256:dd", None).await;
        let deleted_image = manifest(&pool, deleted, "sha256:ee", Some("latest")).await;
        let ScanTarget::DockerManifest(index) = tagged_image else { unreachable!() };
        sqlx::query("INSERT INTO docker_manifest_list_members (list_manifest_id, member_digest) VALUES ($1, 'sha256:cc')").bind(index).execute(&pool).await.unwrap();
        let today = now().date();
        queue.record_pulls(&[pulled, pulled_image, pulled_member, cached, ScanTarget::NpmVersion(Uuid::new_v4())], today).await.unwrap();
        queue.record_pulls(&[forgotten, forgotten_image], today - Duration::days(60)).await.unwrap();

        assert_eq!(queue.enqueue_due(now(), today - Duration::days(30), 100).await.unwrap(), 4);

        assert_eq!(waiting(&queue, &[tagged, pulled, tagged_image, pulled_image]).await, [true; 4]);
        assert_eq!(waiting(&queue, &[forgotten, cached, pulled_member, forgotten_image, deleted_image]).await, [false; 5]);
        assert_eq!(queue.enqueue_due(now(), today - Duration::days(30), 100).await.unwrap(), 0, "what waits is not queued again");
    }

    #[sqlx::test]
    async fn a_pull_never_moves_the_last_pull_back(pool: PgPool) {
        let (queue, target) = queue_with_one_version(&pool).await;
        let today = now().date();
        queue.record_pulls(&[target], today).await.unwrap();
        queue.record_pulls(&[target], today - Duration::days(3)).await.unwrap();

        let day: Date = sqlx::query_scalar("SELECT last_pulled_on FROM npm_version_pulls").fetch_one(&pool).await.unwrap();
        assert_eq!(day, today);
    }

    #[sqlx::test]
    async fn the_periodic_scan_starts_with_the_oldest_and_stops_at_its_limit(pool: PgPool) {
        let repository_id = repository(&pool, "npm", "hosted").await;
        let queue = PostgresScanQueue::new(pool.clone());
        let mut targets = Vec::new();
        for (name, days) in [("recent", 0), ("old", 3), ("oldest", 9), ("unsupported", 20)] {
            let target = npm_version(&pool, repository_id, name, "1.0.0", "local", Some("latest")).await;
            queue.request(target, ScanOrigin::Published).await.unwrap();
            let claim = queue.claim(ScanKind::Npm).await.unwrap().unwrap();
            queue.finish(&claim, if name == "unsupported" { Err(ScanFailure::Unsupported) } else { Ok(COUNTS) }).await.unwrap();
            age_scan(&pool, target, "finished_at", Duration::days(days)).await;
            targets.push(target);
        }
        let never = npm_version(&pool, repository_id, "never", "1.0.0", "local", Some("latest")).await;
        let [recent, old, oldest, unsupported] = targets[..] else { unreachable!() };
        let due = || queue.enqueue_due(now() - Duration::days(1), now().date(), 2);

        assert_eq!(due().await.unwrap(), 2);
        assert_eq!(waiting(&queue, &[never, oldest, old]).await, [true, true, false], "never scanned first, then the oldest");
        assert_eq!(due().await.unwrap(), 0, "the queue is full");

        for _ in 0..2 {
            let claim = queue.claim(ScanKind::Npm).await.unwrap().unwrap();
            queue.finish(&claim, Ok(COUNTS)).await.unwrap();
        }
        assert_eq!(due().await.unwrap(), 1);
        assert_eq!(waiting(&queue, &[old, recent, unsupported]).await, [true, false, false]);
    }

    #[sqlx::test]
    async fn deleting_an_artifact_deletes_its_scan(pool: PgPool) {
        let (queue, target) = queue_with_one_version(&pool).await;
        queue.request(target, ScanOrigin::Published).await.unwrap();
        sqlx::query("DELETE FROM npm_package_versions").execute(&pool).await.unwrap();

        assert_eq!(queue.claim(ScanKind::Npm).await.unwrap(), None);
        assert!(queue.request(target, ScanOrigin::Manual).await.is_err());
    }

    /// The migration's last statements, run on results saved by an earlier release.
    #[sqlx::test]
    async fn results_saved_before_the_states_existed_show_as_scanned(pool: PgPool) {
        let (queue, version) = queue_with_one_version(&pool).await;
        let docker = repository(&pool, "docker", "hosted").await;
        let image = manifest(&pool, docker, "sha256:aa", Some("latest")).await;
        let (ScanTarget::NpmVersion(version_id), ScanTarget::DockerManifest(manifest_id)) = (version, image) else { unreachable!() };
        for (day, findings) in [(1, "[]"), (2, r#"[{"advisory":{"severity":"moderate"}},{"advisory":{"severity":"critical"}},{"advisory":{"severity":"info"}}]"#)] {
            sqlx::query("INSERT INTO npm_dependency_audits (id, npm_package_version_id, scanned_at, packages_scanned, truncated, findings) VALUES (gen_random_uuid(), $1, $2, 1, false, $3::jsonb)")
                .bind(version_id)
                .bind(time::macros::datetime!(2026-12-01 00:00 UTC) + Duration::days(day))
                .bind(findings)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(r#"INSERT INTO docker_image_scans (id, docker_manifest_id, scanned_at, vulnerabilities) VALUES (gen_random_uuid(), $1, now(), '[{"severity":"HIGH"},{"severity":"HIGH"},{"severity":"UNKNOWN"}]')"#)
            .bind(manifest_id)
            .execute(&pool)
            .await
            .unwrap();

        sqlx::raw_sql(include_str!("../../migrations/0018_artifact_scan_states.sql")).execute(&pool).await.unwrap();

        let npm = queue.find(version).await.unwrap().unwrap();
        assert_eq!((npm.status, npm.finished_at), (ScanStatus::Scanned, Some(time::macros::datetime!(2026-12-03 00:00 UTC))));
        assert_eq!(npm.vulnerabilities, Some(VulnerabilityCounts { critical: 1, medium: 1, ..Default::default() }));
        assert_eq!(queue.find(image).await.unwrap().unwrap().vulnerabilities, Some(VulnerabilityCounts { high: 2, ..Default::default() }));
    }
}
