-- The Sigstore provenance bundle a version was published with (`npm publish --provenance`), as the client sent it. Only
-- its subject is checked against the package; its signature is not verified, so nothing here may be shown as verified.
CREATE TABLE IF NOT EXISTS npm_version_attestations (
    version_id UUID PRIMARY KEY REFERENCES npm_package_versions(id) ON DELETE CASCADE,
    predicate_type TEXT NOT NULL,
    bundle JSONB NOT NULL
);
