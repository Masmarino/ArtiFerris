//! What the npm client asks for around provenance: whether a package is public, before generating one, and the Sigstore
//! bundles a version was published with, to verify them itself.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use artiferris_domain::npm_package::{NpmPackageName, NpmVersion};
use artiferris_domain::package_repository::PackageRepositorySummary;
use artiferris_domain::permission::Role;
use serde_json::{Value, json};

use crate::auth::NpmAuthUser;
use crate::authz::{member_is_readable, require_npm_format_repository, require_readable_personal_repository_by_name, require_readable_repository_by_name, require_repository_role};
use crate::errors::{bad_request, npm_error_response};
use crate::organization_resolution::ResolvedOrganization;
use crate::state::NpmState;

type NpmResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

pub fn router() -> Router<NpmState> {
    Router::new()
        .route("/{repository}/-/package/{package}/visibility", get(visibility))
        .route("/{repository}/-/npm/v1/attestations/{spec}", get(attestations))
        .route("/u/{username}/{repo}/-/package/{package}/visibility", get(visibility_personal))
        .route("/u/{username}/{repo}/-/npm/v1/attestations/{spec}", get(attestations_personal))
}

async fn visibility(
    State(state): State<NpmState>,
    Path((repository, package)): Path<(String, String)>,
    resolved_org: ResolvedOrganization,
    user: Option<NpmAuthUser>,
) -> NpmResult {
    let repo = readable_repository(&state, user.as_ref(), &resolved_org, &repository).await?;
    visibility_in(&repo, &package)
}

async fn visibility_personal(State(state): State<NpmState>, Path((username, repo, package)): Path<(String, String, String)>, user: Option<NpmAuthUser>) -> NpmResult {
    let repo = readable_personal_repository(&state, user.as_ref(), &username, &repo).await?;
    visibility_in(&repo, &package)
}

async fn attestations(
    State(state): State<NpmState>,
    Path((repository, spec)): Path<(String, String)>,
    resolved_org: ResolvedOrganization,
    user: Option<NpmAuthUser>,
) -> NpmResult {
    let repo = readable_repository(&state, user.as_ref(), &resolved_org, &repository).await?;
    attestations_in(&state, user.as_ref(), &repo, &spec).await
}

async fn attestations_personal(State(state): State<NpmState>, Path((username, repo, spec)): Path<(String, String, String)>, user: Option<NpmAuthUser>) -> NpmResult {
    let repo = readable_personal_repository(&state, user.as_ref(), &username, &repo).await?;
    attestations_in(&state, user.as_ref(), &repo, &spec).await
}

/// The same access checks as the package's metadata.
async fn readable_repository(state: &NpmState, user: Option<&NpmAuthUser>, organization: &ResolvedOrganization, name: &str) -> Result<PackageRepositorySummary, (StatusCode, Json<Value>)> {
    let not_found = |status| (status, Json(json!({ "error": "repository not found or inaccessible" })));
    let (repo, caller) = require_readable_repository_by_name(state, user, organization.0.id, name).await.map_err(not_found)?;
    require_npm_format_repository(&repo).map_err(not_found)?;
    if let Some(caller) = caller {
        require_repository_role(state, caller, repo.id, repo.organization_id, Role::Read).await.map_err(|status| (status, Json(json!({ "error": "forbidden" }))))?;
    }
    Ok(repo)
}

async fn readable_personal_repository(state: &NpmState, user: Option<&NpmAuthUser>, username: &str, name: &str) -> Result<PackageRepositorySummary, (StatusCode, Json<Value>)> {
    let (repo, _caller) = require_readable_personal_repository_by_name(state, user, username, name)
        .await
        .map_err(|status| (status, Json(json!({ "error": "repository not found or inaccessible" }))))?;
    Ok(repo)
}

/// Visibility belongs to the repository here, so a package that does not exist yet gets the answer it will have. npm
/// refuses to generate a provenance, which it writes to a public log, for a package that is not public.
fn visibility_in(repo: &PackageRepositorySummary, package: &str) -> NpmResult {
    NpmPackageName::parse(package).map_err(|_| bad_request("invalid package name"))?;
    Ok(Json(json!({ "public": repo.is_public })))
}

async fn attestations_in(state: &NpmState, user: Option<&NpmAuthUser>, repo: &PackageRepositorySummary, spec: &str) -> NpmResult {
    let (name, version) = spec
        .rsplit_once('@')
        .and_then(|(name, version)| Some((NpmPackageName::parse(name).ok()?, NpmVersion::parse(version).ok()?)))
        .ok_or_else(|| bad_request("expected <package>@<version>"))?;
    let provenance = state
        .metadata
        .provenance(repo.id, &name, &version, move |member: &PackageRepositorySummary| member_is_readable(state, user, member.id, member.organization_id, member.is_public))
        .await
        .map_err(npm_error_response)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(json!({ "error": "no attestation for this version" }))))?;
    Ok(Json(json!({ "attestations": [{ "predicateType": provenance.predicate_type, "bundle": provenance.bundle }] })))
}
