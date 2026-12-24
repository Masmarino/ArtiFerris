use async_trait::async_trait;
use time::OffsetDateTime;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub id: Uuid,
    #[serde(with = "crate::rfc3339")]
    pub recorded_at: OffsetDateTime,
    pub total_users: i64,
    pub total_repositories: i64,
    pub total_storage_bytes: i64,
}

#[async_trait]
pub trait MetricsSnapshotRepositoryPort: Send + Sync {
    async fn save(&self, snapshot: &MetricsSnapshot) -> Result<(), DomainError>;
    /// Snapshots recorded at or after `since`, oldest first.
    async fn list_since(&self, since: OffsetDateTime) -> Result<Vec<MetricsSnapshot>, DomainError>;
}
