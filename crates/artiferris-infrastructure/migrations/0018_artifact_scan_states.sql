-- One scan state per npm version and per Docker manifest, which is also the scan queue: a row waits (`pending`), is
-- taken by one worker (`scanning`), then ends (`scanned` or `failed`). The results stay in npm_dependency_audits and
-- docker_image_scans, so the last one is still readable while a new scan waits or runs. No row: never scanned.
CREATE TABLE IF NOT EXISTS artifact_scans (
    id UUID PRIMARY KEY,
    npm_package_version_id UUID UNIQUE REFERENCES npm_package_versions(id) ON DELETE CASCADE,
    docker_manifest_id UUID UNIQUE REFERENCES docker_manifests(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('pending', 'scanning', 'scanned', 'failed')),
    origin TEXT NOT NULL CHECK (origin IN ('published', 'manual', 'periodic')),
    requested_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    -- A stable code, never the scanner's own message.
    failure_reason TEXT,
    -- Times a worker took this scan since it was asked for.
    attempts INTEGER NOT NULL DEFAULT 0,
    -- Names the worker's turn: a worker that lost it can no longer write the outcome.
    claim_id UUID,
    -- Counts of the last result, NULL if there is none.
    critical BIGINT,
    high BIGINT,
    medium BIGINT,
    low BIGINT,
    CHECK (num_nonnulls(npm_package_version_id, docker_manifest_id) = 1),
    CHECK (num_nonnulls(critical, high, medium, low) IN (0, 4))
);

CREATE INDEX IF NOT EXISTS artifact_scans_open_idx ON artifact_scans (status, requested_at) WHERE status IN ('pending', 'scanning');

-- The day an artifact was last pulled, which decides whether an untagged one is still worth scanning.
CREATE TABLE IF NOT EXISTS npm_version_pulls (
    npm_package_version_id UUID PRIMARY KEY REFERENCES npm_package_versions(id) ON DELETE CASCADE,
    last_pulled_on DATE NOT NULL
);

CREATE TABLE IF NOT EXISTS docker_manifest_pulls (
    docker_manifest_id UUID PRIMARY KEY REFERENCES docker_manifests(id) ON DELETE CASCADE,
    last_pulled_on DATE NOT NULL
);

-- When the vulnerability database a scan used was published. NULL for the scans made before this column.
ALTER TABLE docker_image_scans ADD COLUMN IF NOT EXISTS database_updated_at TIMESTAMPTZ;

-- Hours between two scans of the same artifact, 0 to turn the periodic scan off. Only the public organization's row counts.
ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS rescan_interval_hours INTEGER NOT NULL DEFAULT 24;

-- What was scanned before this table existed is scanned, at the date of its last result.
INSERT INTO artifact_scans (id, npm_package_version_id, status, origin, requested_at, started_at, finished_at, critical, high, medium, low)
SELECT gen_random_uuid(), a.npm_package_version_id, 'scanned', 'published', a.scanned_at, a.scanned_at, a.scanned_at, c.critical, c.high, c.medium, c.low
FROM (SELECT DISTINCT ON (npm_package_version_id) npm_package_version_id, scanned_at, findings FROM npm_dependency_audits ORDER BY npm_package_version_id, scanned_at DESC) a
CROSS JOIN LATERAL (
    SELECT count(*) FILTER (WHERE s = 'critical') AS critical, count(*) FILTER (WHERE s = 'high') AS high,
           count(*) FILTER (WHERE s IN ('medium', 'moderate')) AS medium, count(*) FILTER (WHERE s = 'low') AS low
    FROM (SELECT lower(f -> 'advisory' ->> 'severity') AS s FROM jsonb_array_elements(a.findings) f) severities
) c
ON CONFLICT DO NOTHING;

INSERT INTO artifact_scans (id, docker_manifest_id, status, origin, requested_at, started_at, finished_at, critical, high, medium, low)
SELECT gen_random_uuid(), a.docker_manifest_id, 'scanned', 'published', a.scanned_at, a.scanned_at, a.scanned_at, c.critical, c.high, c.medium, c.low
FROM (SELECT DISTINCT ON (docker_manifest_id) docker_manifest_id, scanned_at, vulnerabilities FROM docker_image_scans ORDER BY docker_manifest_id, scanned_at DESC) a
CROSS JOIN LATERAL (
    SELECT count(*) FILTER (WHERE s = 'critical') AS critical, count(*) FILTER (WHERE s = 'high') AS high,
           count(*) FILTER (WHERE s IN ('medium', 'moderate')) AS medium, count(*) FILTER (WHERE s = 'low') AS low
    FROM (SELECT lower(v ->> 'severity') AS s FROM jsonb_array_elements(a.vulnerabilities) v) severities
) c
ON CONFLICT DO NOTHING;
