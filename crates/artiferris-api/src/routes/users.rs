use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use artiferris_domain::audit::{AdminAuditEvent, AdminAuditRecord};
use uuid::Uuid;

use crate::auth_middleware::AuthUser;
use crate::authz::{require_organization_admin, require_super_admin};
use crate::dto::{application_error_response, ErrorResponse, InvitationMailResponse, PasswordResetMailResponse};
use crate::organization_middleware::ResolvedOrganization;
use crate::route_access::TokenRefusal;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{id}", get(get_user).delete(delete_user))
        .route("/api/users/{id}/super-admin", axum::routing::put(set_super_admin))
        .route("/api/users/{id}/resend-invitation", axum::routing::post(resend_invitation))
        .route("/api/users/{id}/mfa", axum::routing::delete(reset_mfa))
        .route("/api/users/{id}/reset-password", axum::routing::post(reset_password))
        .route("/api/users/lookup", get(lookup_user))
        .route("/api/users/search", get(search_users))
        .route("/api/users/{id}/permissions", get(list_user_permissions))
}

#[derive(Deserialize)]
struct CreateUserRequest {
    email: String,
    is_super_admin: bool,
    #[serde(default)]
    is_organization_admin: bool,
}

#[derive(Serialize)]
struct UserResponse {
    id: Uuid,
    username: String,
    is_super_admin: bool,
    organization_id: Uuid,
    email: Option<String>,
    /// `true` until the invitation link is used to set a real password.
    invitation_pending: bool,
    #[serde(with = "artiferris_domain::rfc3339")]
    created_at: time::OffsetDateTime,
    /// When the pending invitation's link stops working (already past for an expired one); `null` without one.
    #[serde(with = "artiferris_domain::rfc3339::option")]
    invitation_expires_at: Option<time::OffsetDateTime>,
    /// Whether the account has a second factor: a confirmed authenticator app or a passkey.
    mfa_enabled: bool,
}

/// The invited account, and what became of its activation mail.
#[derive(Serialize)]
struct InvitedUserResponse {
    #[serde(flatten)]
    user: UserResponse,
    #[serde(flatten)]
    mail: InvitationMailResponse,
}

type ApiError = (StatusCode, Json<ErrorResponse>);

fn internal_error() -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string())))
}

/// What the admin lists show of each account, its invitation and its second factor read in one batch per kind (no
/// query, and no secret read, per account).
async fn user_responses(state: &AppState, users: Vec<artiferris_domain::user::User>) -> Result<Vec<UserResponse>, ApiError> {
    let ids: Vec<Uuid> = users.iter().map(|u| u.id).collect();
    let expiries = state.user_invitations.invitation_expiries(&ids).await.map_err(|_| internal_error())?;
    let with_app = state.totp_credentials.confirmed_among(&ids).await.map_err(|_| internal_error())?;
    let with_passkey = state.webauthn_credentials.holders_among(&ids).await.map_err(|_| internal_error())?;
    Ok(users
        .into_iter()
        .map(|u| UserResponse {
            invitation_pending: expiries.contains_key(&u.id),
            invitation_expires_at: expiries.get(&u.id).copied(),
            mfa_enabled: with_app.contains(&u.id) || with_passkey.contains(&u.id),
            created_at: u.created_at,
            id: u.id,
            username: u.username.as_str().to_string(),
            is_super_admin: u.is_super_admin,
            organization_id: u.organization_id,
            email: u.email,
        })
        .collect())
}

/// An organization admin only sees their own organization's users, not everyone's.
async fn list_users(State(state): State<AppState>, user: AuthUser) -> Result<Json<Vec<UserResponse>>, (StatusCode, Json<ErrorResponse>)> {
    if !user.is_super_admin && !user.is_organization_admin {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse::message("forbidden".to_string()))));
    }
    let users = state.users.list_all().await.map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?;
    let users: Vec<_> = if user.is_super_admin { users } else { users.into_iter().filter(|u| u.organization_id == user.organization_id).collect() };
    let result = user_responses(&state, users).await?;
    Ok(Json(result))
}

/// An organization admin can view any user in their own organization, same as a super-admin.
async fn get_user(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<Json<UserResponse>, (StatusCode, Json<ErrorResponse>)> {
    let target = state
        .users
        .find_by_id(id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?
        .ok_or((StatusCode::NOT_FOUND, Json(ErrorResponse::message("user not found".to_string()))))?;
    require_organization_admin(&user, target.organization_id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    let mut responses = user_responses(&state, vec![target]).await?;
    Ok(Json(responses.remove(0)))
}

async fn create_user(
    State(state): State<AppState>,
    user: AuthUser,
    resolved_org: ResolvedOrganization,
    Json(body): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<InvitedUserResponse>), (StatusCode, Json<ErrorResponse>)> {
    require_super_admin(&user).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    if body.is_super_admin || body.is_organization_admin {
        user.require_session().map_err(TokenRefusal::into_error)?;
    }
    let delivery = state
        .invite_user
        .execute(resolved_org.0.id, body.is_organization_admin, &body.email, body.is_super_admin, user.id)
        .await
        .map_err(|e| application_error_response("failed to invite user", e))?;
    let invited = state.users.find_by_id(delivery.user_id).await.ok().flatten().ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?;
    let mut responses = user_responses(&state, vec![invited]).await?;
    Ok((StatusCode::CREATED, Json(InvitedUserResponse { user: responses.remove(0), mail: delivery.undelivered.into() })))
}

/// Same reach as get_user, but an organization admin can never act on a super-admin account even in their own org — that's a global privilege, not theirs to touch.
async fn resend_invitation(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<Json<InvitationMailResponse>, (StatusCode, Json<ErrorResponse>)> {
    let target = state
        .users
        .find_by_id(id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?;
    if !user.is_super_admin {
        let target = target.as_ref().ok_or((StatusCode::NOT_FOUND, Json(ErrorResponse::message("user not found".to_string()))))?;
        require_organization_admin(&user, target.organization_id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
        if target.is_super_admin {
            return Err((StatusCode::FORBIDDEN, Json(ErrorResponse::message("forbidden".to_string()))));
        }
    }
    let delivery = state.resend_invitation.execute(id, user.id).await.map_err(|e| application_error_response("failed to resend invitation", e))?;
    Ok(Json(delivery.undelivered.into()))
}

/// Same super-admin-target carve-out as resend_invitation.
async fn delete_user(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let target = state
        .users
        .find_by_id(id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?;
    if !user.is_super_admin {
        let target = target.as_ref().ok_or((StatusCode::NOT_FOUND, Json(ErrorResponse::message("user not found".to_string()))))?;
        require_organization_admin(&user, target.organization_id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
        if target.is_super_admin {
            return Err((StatusCode::FORBIDDEN, Json(ErrorResponse::message("forbidden".to_string()))));
        }
    }
    let audit = target.map(|target| AdminAuditRecord {
        event: AdminAuditEvent::UserDeleted { user_id: target.id, organization_id: target.organization_id, username: target.username.as_str().to_string() },
        actor_id: Some(user.id),
    });
    state.delete_user.execute(id, audit.as_ref()).await.map_err(|e| application_error_response("failed to delete user", e))?;
    Ok(StatusCode::NO_CONTENT)
}

/// For someone who lost every second factor: removes them all and signs the account out everywhere; they set one up
/// again at their next sign-in. Same reach as delete_user, super-admin targets included.
async fn reset_mfa(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let target = state
        .users
        .find_by_id(id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?
        .ok_or((StatusCode::NOT_FOUND, Json(ErrorResponse::message("user not found".to_string()))))?;
    if !user.is_super_admin {
        require_organization_admin(&user, target.organization_id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
        if target.is_super_admin {
            return Err((StatusCode::FORBIDDEN, Json(ErrorResponse::message("forbidden".to_string()))));
        }
    }
    state.reset_mfa.execute(target.id, target.organization_id, user.id).await.map_err(|e| application_error_response("failed to reset second factors", e))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Voids the account's password, signs it out everywhere and mails a link valid for one hour; when the mail cannot go
/// out, the link comes back. Same reach as reset_mfa. Refused for one's own account, an account still invited, and an
/// organization whose identity provider manages its passwords.
async fn reset_password(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<Json<PasswordResetMailResponse>, (StatusCode, Json<ErrorResponse>)> {
    let target = state
        .users
        .find_by_id(id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?
        .ok_or((StatusCode::NOT_FOUND, Json(ErrorResponse::message("user not found".to_string()))))?;
    if !user.is_super_admin {
        require_organization_admin(&user, target.organization_id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
        if target.is_super_admin {
            return Err((StatusCode::FORBIDDEN, Json(ErrorResponse::message("forbidden".to_string()))));
        }
    }
    let undelivered = state.reset_password.execute(target.id, user.id).await.map_err(|e| application_error_response("failed to reset password", e))?;
    Ok(Json(undelivered.into()))
}

#[derive(Deserialize)]
struct SetSuperAdminRequest {
    is_super_admin: bool,
}

async fn set_super_admin(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<SetSuperAdminRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    require_super_admin(&user).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    state.set_super_admin.execute(id, body.is_super_admin, user.id).await.map_err(|e| application_error_response("failed to change super-admin status", e))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct LookupQuery {
    username: String,
}

/// No `is_super_admin` — this is open to every authenticated caller.
#[derive(Serialize)]
struct UserLookupResponse {
    id: Uuid,
    username: String,
}

/// Scoped to the caller's own organization (`user.organization_id`), never the Host-resolved one:
/// `ResolvedOrganization` comes from the `Host` header, so scoping on it let any authenticated user enumerate another
/// organization's usernames by spoofing its subdomain.
async fn lookup_user(State(state): State<AppState>, user: AuthUser, Query(params): Query<LookupQuery>) -> Result<Json<UserLookupResponse>, (StatusCode, Json<ErrorResponse>)> {
    let not_found = || (StatusCode::NOT_FOUND, Json(ErrorResponse::message("user not found".to_string())));
    let username = artiferris_domain::user::Username::parse(&params.username).map_err(|_| not_found())?;
    let target = state
        .users
        .find_by_username(&username)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?
        .ok_or_else(not_found)?;
    if !user.is_super_admin && target.organization_id != user.organization_id {
        return Err(not_found());
    }
    Ok(Json(UserLookupResponse { id: target.id, username: target.username.as_str().to_string() }))
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
}

const SEARCH_RESULT_LIMIT: usize = 10;

/// Same privacy contract as `lookup_user`. An empty `q` returns nothing. Scoped to the caller's own organization, never
/// the Host-resolved one, for the same reason.
async fn search_users(State(state): State<AppState>, user: AuthUser, Query(params): Query<SearchQuery>) -> Result<Json<Vec<UserLookupResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let query = params.q.trim().to_lowercase();
    if query.is_empty() {
        return Ok(Json(vec![]));
    }
    // Scoped in SQL (and cross-organization for a super-admin, like `list_users`) instead of filtering a full-table
    // read.
    let matches = if user.is_super_admin {
        state.users.search_all_organizations(&query, SEARCH_RESULT_LIMIT as i64).await
    } else {
        state.users.search_by_organization(user.organization_id, &query, SEARCH_RESULT_LIMIT as i64).await
    }
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?;
    Ok(Json(matches.into_iter().map(|u| UserLookupResponse { id: u.id, username: u.username.as_str().to_string() }).collect()))
}

#[derive(Serialize)]
struct UserPermissionEntryResponse {
    repository_id: Uuid,
    repository_name: String,
    format: artiferris_domain::package_repository::RepositoryFormat,
    role: artiferris_domain::permission::Role,
}

/// Same reach as get_user (view-only, so no super-admin-target carve-out is needed here).
async fn list_user_permissions(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<UserPermissionEntryResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let target = state
        .users
        .find_by_id(id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?
        .ok_or((StatusCode::NOT_FOUND, Json(ErrorResponse::message("user not found".to_string()))))?;
    if !user.is_super_admin {
        require_organization_admin(&user, target.organization_id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    }
    let entries = state
        .permissions
        .list_for_user(id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?;
    let repos: std::collections::HashMap<Uuid, _> = state
        .repositories
        .list_all()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    let result = entries
        .into_iter()
        .filter_map(|(repository_id, role)| repos.get(&repository_id).map(|repo| (repository_id, role, repo)))
        // A non-super-admin caller sees the target's grants only within the target's own (non-personal) organization:
        // personal-namespace projects are theirs alone.
        .filter(|(_, _, repo)| user.is_super_admin || repo.organization_id == target.organization_id)
        .map(|(repository_id, role, repo)| UserPermissionEntryResponse { repository_id, repository_name: repo.name.clone(), format: repo.format, role })
        .collect();
    Ok(Json(result))
}

#[cfg(test)]
mod tests {
    use crate::config::Config;
    use crate::{build_router, state::AppState};
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use artiferris_domain::package_repository::{RepositoryFormat, RepositoryType};
    use artiferris_domain::permission::Role;
    use tower::ServiceExt;
    use uuid::Uuid;

    async fn create_org(state: &AppState, id: Uuid, slug: &str) {
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id,
                slug: artiferris_domain::organization::OrganizationSlug::parse(slug).unwrap(),
                display_name: slug.to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
    }

    fn test_config() -> Config {
        Config {
            database_url: String::new(),
            jwt_secret: "test-secret".to_string(),
            secrets_encryption_key: "test-secrets-encryption-key".to_string(),
            storage_root: std::env::temp_dir().to_string_lossy().to_string(),
            bind_addr: "0.0.0.0:0".to_string(),
            cors_allowed_origin: None,
            docker_token_realm_override: None,
            public_url: "http://localhost:4200".to_string(),
            db_max_connections: artiferris_infrastructure::postgres::DEFAULT_DB_MAX_CONNECTIONS,
            artiferris_base_domain: "artiferris.localhost".to_string(),
            trusted_proxy_ips: std::collections::HashSet::new(),
            audit_retention_days: None,
        }
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn super_admin_can_create_a_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::from(r#"{"email":"newuser@example.com","is_super_admin":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::CREATED);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["email"], "newuser@example.com");
        assert_eq!(json["invitation_pending"], true);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_newly_invited_user_shows_as_pending_in_the_user_list(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::from(r#"{"email":"invitee@example.com","is_super_admin":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        let response = app
            .oneshot(Request::builder().uri("/api/users").header("authorization", format!("Bearer {admin_token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let invitee = json.as_array().unwrap().iter().find(|u| u["email"] == "invitee@example.com").unwrap();
        assert!(invitee["username"].as_str().unwrap().starts_with("invite-"));
        assert_eq!(invitee["invitation_pending"], true);
        let admin = json.as_array().unwrap().iter().find(|u| u["username"] == "admin").unwrap();
        assert_eq!(admin["invitation_pending"], false, "a user created outside the invitation flow must not show as pending");
        // The list says when each account was created, when an invitation expires, and whether a second factor is set.
        let expires = artiferris_domain::rfc3339::parse(invitee["invitation_expires_at"].as_str().unwrap()).unwrap();
        assert!(expires > time::OffsetDateTime::now_utc() + time::Duration::hours(23), "an invitation lasts 24 hours");
        assert_eq!(admin["invitation_expires_at"], serde_json::Value::Null);
        assert!(artiferris_domain::rfc3339::parse(admin["created_at"].as_str().unwrap()).is_ok());
        assert_eq!(admin["mfa_enabled"], false);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn the_user_list_says_who_has_a_second_factor(pool: sqlx::PgPool) {
        let state = AppState::build(pool.clone(), &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        state.create_user.execute(public, "admin", "sup3r-s3cret!", true).await.unwrap();
        state.create_user.execute(public, "with-app", "sup3r-s3cret!", false).await.unwrap();
        state.create_user.execute(public, "half-done", "sup3r-s3cret!", false).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);
        for (username, confirmed) in [("with-app", true), ("half-done", false)] {
            sqlx::query(
                "INSERT INTO totp_credentials (user_id, encrypted_secret, secret_nonce, confirmed, created_at) \
                 SELECT id, '\\x00'::bytea, '\\x00'::bytea, $2, now() FROM users WHERE username = $1",
            )
            .bind(username)
            .bind(confirmed)
            .execute(&pool)
            .await
            .unwrap();
        }

        let response = app
            .oneshot(Request::builder().uri("/api/users").header("authorization", format!("Bearer {admin_token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
        let mfa = |name: &str| json.as_array().unwrap().iter().find(|u| u["username"] == name).unwrap()["mfa_enabled"].clone();

        assert_eq!(mfa("with-app"), true);
        assert_eq!(mfa("half-done"), false, "an enrolment never confirmed is no second factor");
        assert_eq!(mfa("admin"), false);
    }

    async fn send_delete(app: &axum::Router, uri: &str, token: &str) -> (axum::http::StatusCode, serde_json::Value) {
        let response = app.clone().oneshot(Request::builder().method("DELETE").uri(uri).header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null))
    }

    async fn give_second_factors(pool: &sqlx::PgPool, username: &str) {
        sqlx::query(
            "INSERT INTO totp_credentials (user_id, encrypted_secret, secret_nonce, confirmed, created_at) \
             SELECT id, '\\x00'::bytea, '\\x00'::bytea, true, now() FROM users WHERE username = $1",
        )
        .bind(username)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO webauthn_credentials (id, user_id, name, passkey_data, created_at) SELECT $1, id, 'key', '\\x00'::bytea, now() FROM users WHERE username = $2")
            .bind(Uuid::new_v4())
            .bind(username)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn send_json(app: &axum::Router, method: &str, uri: &str, token: Option<&str>, body: serde_json::Value) -> (axum::http::StatusCode, serde_json::Value) {
        let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = app.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null))
    }

    fn token_of(reset_url: &str) -> String {
        reset_url.split("#token=").nth(1).unwrap().to_string()
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_password_reset_voids_the_old_password_and_its_link_sets_a_new_one(pool: sqlx::PgPool) {
        let state = AppState::build(pool.clone(), &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        state.create_user.execute(public, "admin", "sup3r-s3cret!", true).await.unwrap();
        let target = state.create_user.execute(public, "forgetful", "old-s3cret!", false).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());

        let (status, body) = send_json(&app, "POST", &format!("/api/users/{target}/reset-password"), Some(&admin_token), serde_json::json!({})).await;

        assert_eq!(status, axum::http::StatusCode::OK);
        // No verified address to mail it to: the link comes back for the administrator.
        assert_eq!(body["email_sent"], false);
        assert_eq!(body["email_error"], "email_no_address");
        let reset_url = body["reset_url"].as_str().unwrap();
        assert!(reset_url.contains("/reset-password#token="));
        assert!(state.authenticate_user.execute("forgetful", "old-s3cret!").await.is_err(), "the old password stops working at once");

        let token = token_of(reset_url);
        let (status, _) = send_json(&app, "POST", "/api/auth/reset-password", None, serde_json::json!({ "token": token, "new_password": "n3w-s3cret!" })).await;
        assert_eq!(status, axum::http::StatusCode::NO_CONTENT);
        assert!(state.authenticate_user.execute("forgetful", "n3w-s3cret!").await.is_ok());

        let (status, body) = send_json(&app, "POST", "/api/auth/reset-password", None, serde_json::json!({ "token": token, "new_password": "an0ther-s3cret!" })).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "a link works once");
        assert_eq!(body["code"], "password_reset_link_invalid");
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM domain_events WHERE event_type = 'PasswordReset'").fetch_one(&pool).await.unwrap();
        assert_eq!(audited, 1);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_reset_for_a_verified_address_says_why_the_mail_did_not_go_out(pool: sqlx::PgPool) {
        let state = AppState::build(pool.clone(), &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        state.create_user.execute(public, "admin", "sup3r-s3cret!", true).await.unwrap();
        let target = state.create_user.execute(public, "forgetful", "old-s3cret!", false).await.unwrap();
        sqlx::query("UPDATE users SET email = 'forgetful@example.com', email_verified = true WHERE id = $1").bind(target).execute(&pool).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let (_, body) = send_json(&app, "POST", &format!("/api/users/{target}/reset-password"), Some(&admin_token), serde_json::json!({})).await;

        assert_eq!(body["email_error"], "email_not_configured");
        assert!(body["reset_url"].is_string());
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_password_reset_link_refuses_a_too_short_password_without_being_used(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        state.create_user.execute(public, "admin", "sup3r-s3cret!", true).await.unwrap();
        let target = state.create_user.execute(public, "forgetful", "old-s3cret!", false).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);
        let (_, body) = send_json(&app, "POST", &format!("/api/users/{target}/reset-password"), Some(&admin_token), serde_json::json!({})).await;
        let token = token_of(body["reset_url"].as_str().unwrap());

        let (status, _) = send_json(&app, "POST", "/api/auth/reset-password", None, serde_json::json!({ "token": token, "new_password": "short" })).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);

        let (status, _) = send_json(&app, "POST", "/api/auth/reset-password", None, serde_json::json!({ "token": token, "new_password": "l0nger-s3cret!" })).await;
        assert_eq!(status, axum::http::StatusCode::NO_CONTENT, "the refused password did not burn the link");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_malformed_or_unknown_reset_link_is_refused_alike(pool: sqlx::PgPool) {
        let app = build_router(AppState::build(pool, &test_config()));

        for token in ["not-a-token", &"a".repeat(64)] {
            let (status, body) = send_json(&app, "POST", "/api/auth/reset-password", None, serde_json::json!({ "token": token, "new_password": "l0nger-s3cret!" })).await;
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
            assert_eq!(body["code"], "password_reset_link_invalid");
        }
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_password_reset_is_refused_for_ones_own_account_and_for_an_invitation(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let admin = state.create_user.execute(public, "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let invited = state.invite_user.execute(public, false, "invitee@example.com", false, admin).await.unwrap().user_id;
        let app = build_router(state);

        let (status, body) = send_json(&app, "POST", &format!("/api/users/{admin}/reset-password"), Some(&admin_token), serde_json::json!({})).await;
        assert_eq!((status, body["code"].clone()), (axum::http::StatusCode::BAD_REQUEST, serde_json::json!("own_password_reset")));

        let (status, body) = send_json(&app, "POST", &format!("/api/users/{invited}/reset-password"), Some(&admin_token), serde_json::json!({})).await;
        assert_eq!((status, body["code"].clone()), (axum::http::StatusCode::BAD_REQUEST, serde_json::json!("account_not_activated")));
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_password_reset_is_refused_where_an_identity_provider_manages_passwords(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        state.create_user.execute(public, "admin", "sup3r-s3cret!", true).await.unwrap();
        let target = state.create_user.execute(public, "directory-user", "old-s3cret!", false).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        state
            .identity_providers
            .set(
                public,
                &artiferris_domain::sso::IdentityProviderConfig::Ldap(artiferris_domain::sso::LdapConfig {
                    server_url: "ldap://dc.corp.example:389".to_string(),
                    bind_dn: "cn=service,dc=corp,dc=example".to_string(),
                    bind_password: "s3cret!".to_string(),
                    user_search_base: "ou=people,dc=corp,dc=example".to_string(),
                    user_search_filter: "(uid={username})".to_string(),
                    email_attribute: "mail".to_string(),
                }),
                None,
            )
            .await
            .unwrap();
        let app = build_router(state.clone());

        let (status, body) = send_json(&app, "POST", &format!("/api/users/{target}/reset-password"), Some(&admin_token), serde_json::json!({})).await;

        assert_eq!((status, body["code"].clone()), (axum::http::StatusCode::BAD_REQUEST, serde_json::json!("password_managed_by_identity_provider")));
        assert!(state.authenticate_user.execute("directory-user", "old-s3cret!").await.is_ok(), "nothing changed");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_reset_a_super_admins_password(pool: sqlx::PgPool) {
        let state = AppState::build(pool.clone(), &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let super_admin = state.create_user.execute(public, "root", "sup3r-s3cret!", true).await.unwrap();
        let org_admin = state.create_user.execute(public, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        sqlx::query("UPDATE users SET is_organization_admin = true WHERE id = $1").bind(org_admin).execute(&pool).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());

        let (status, _) = send_json(&app, "POST", &format!("/api/users/{super_admin}/reset-password"), Some(&org_admin_token), serde_json::json!({})).await;

        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        assert!(state.authenticate_user.execute("root", "sup3r-s3cret!").await.is_ok(), "nothing changed");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn resetting_the_second_factors_removes_them_and_signs_the_account_out(pool: sqlx::PgPool) {
        let state = AppState::build(pool.clone(), &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        state.create_user.execute(public, "admin", "sup3r-s3cret!", true).await.unwrap();
        let target = state.create_user.execute(public, "lost-phone", "sup3r-s3cret!", false).await.unwrap();
        give_second_factors(&pool, "lost-phone").await;
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let target_token = state.authenticate_user.execute("lost-phone", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);
        // Past `iat`'s whole-second precision, or the ordering against the revocation is ambiguous.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

        let (status, _) = send_delete(&app, &format!("/api/users/{target}/mfa"), &admin_token).await;

        assert_eq!(status, axum::http::StatusCode::NO_CONTENT);
        let factors: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM totp_credentials WHERE user_id = $1) + (SELECT count(*) FROM webauthn_credentials WHERE user_id = $1)")
            .bind(target)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(factors, 0);
        let me = app.clone().oneshot(Request::builder().uri("/api/me").header("authorization", format!("Bearer {target_token}")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(me.status(), axum::http::StatusCode::UNAUTHORIZED, "signed out everywhere");
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM domain_events WHERE event_type = 'MfaReset' AND actor_id IS NOT NULL").fetch_one(&pool).await.unwrap();
        assert_eq!(audited, 1);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn resetting_an_account_without_a_second_factor_is_refused(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        state.create_user.execute(public, "admin", "sup3r-s3cret!", true).await.unwrap();
        let target = state.create_user.execute(public, "no-factor", "sup3r-s3cret!", false).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let (status, body) = send_delete(&app, &format!("/api/users/{target}/mfa"), &admin_token).await;

        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "mfa_not_enrolled");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_reset_a_super_admins_second_factors(pool: sqlx::PgPool) {
        let state = AppState::build(pool.clone(), &test_config());
        let public = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let super_admin = state.create_user.execute(public, "root", "sup3r-s3cret!", true).await.unwrap();
        let org_admin = state.create_user.execute(public, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        sqlx::query("UPDATE users SET is_organization_admin = true WHERE id = $1").bind(org_admin).execute(&pool).await.unwrap();
        give_second_factors(&pool, "root").await;
        let org_admin_token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let (status, _) = send_delete(&app, &format!("/api/users/{super_admin}/mfa"), &org_admin_token).await;

        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn resetting_the_second_factors_of_an_unknown_account_is_not_found(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let (status, _) = send_delete(&app, &format!("/api/users/{}/mfa", Uuid::new_v4()), &admin_token).await;

        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
    }

    /// No SMTP configured: the new token replaced the old one, so its link comes back for the administrator to pass on.
    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn super_admin_can_resend_an_invitation(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());

        let create_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::from(r#"{"email":"invitee@example.com","is_super_admin":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(create_response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let user_id = json["id"].as_str().unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/users/{user_id}/resend-invitation"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["email_sent"], false);
        assert_eq!(body["email_error"], "email_not_configured");
        assert!(body["activation_url"].as_str().unwrap().contains("/activate#token="));
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_invitation_whose_mail_could_not_go_out_carries_its_activation_link(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::from(r#"{"email":"invitee@example.com","is_super_admin":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::CREATED);
        let body: serde_json::Value = serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["email"], "invitee@example.com");
        assert_eq!(body["invitation_pending"], true);
        assert_eq!(body["email_sent"], false);
        assert_eq!(body["email_error"], "email_not_configured");
        assert!(body["activation_url"].as_str().unwrap().contains("/activate#token="));
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn resending_an_invitation_for_an_unknown_user_fails(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/users/{}/resend-invitation", Uuid::new_v4()))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_admin_cannot_resend_an_invitation(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let target_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "victim", "sup3r-s3cret!", false).await.unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("regular", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/users/{target_id}/resend-invitation"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_admin_cannot_create_a_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("regular", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"email":"newuser@example.com","is_super_admin":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn super_admin_can_delete_a_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let create_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::from(r#"{"email":"doomed@example.com","is_super_admin":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_response.status(), axum::http::StatusCode::CREATED);
        let body = to_bytes(create_response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let user_id = json["id"].as_str().unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/users/{user_id}"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn super_admin_can_get_a_single_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let target_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/users/{target_id}"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["username"], "florian");
        assert_eq!(json["is_super_admin"], false);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn getting_an_unknown_user_returns_404(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/users/{}", Uuid::new_v4()))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_admin_cannot_get_a_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let target_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/users/{target_id}"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn deleting_the_last_super_admin_is_rejected_with_409(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let admin_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "regular", "sup3r-s3cret!", false).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/users/{admin_id}"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_be_deleted_when_another_one_remains(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let second_admin_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "second-admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/users/{second_admin_id}"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_admin_cannot_delete_a_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let target_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "victim", "sup3r-s3cret!", false).await.unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("regular", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/users/{target_id}"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn lookup_finds_an_existing_username(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/lookup?username=florian")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["username"], "florian");
        assert!(json["id"].is_string());
        assert!(json.get("is_super_admin").is_none(), "lookup must not expose admin status: {json}");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn search_matches_a_username_substring_case_insensitively(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian-simon", "sup3r-s3cret!", false).await.unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "someone-else", "sup3r-s3cret!", false).await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/search?q=FLOR")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let results: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(results.as_array().unwrap().len(), 1);
        assert_eq!(results[0]["username"], "florian-simon");
        assert!(results[0].get("is_super_admin").is_none());
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn search_returns_no_results_for_an_empty_query(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/search?q=")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let results: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(results.as_array().unwrap().len(), 0);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn search_caps_results_at_the_limit(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        for i in 0..15 {
            state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), &format!("match-user-{i:02}"), "sup3r-s3cret!", false).await.unwrap();
        }
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/search?q=match")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let results: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(results.as_array().unwrap().len(), 10);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn lookup_returns_404_for_an_unknown_username(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/lookup?username=ghost")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn lookup_cannot_find_a_user_in_another_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id: acme_id,
                slug: artiferris_domain::organization::OrganizationSlug::parse("acme").unwrap(),
                display_name: "Acme".to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "public-regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("public-regular", "sup3r-s3cret!").await.unwrap();
        state.create_user.execute(acme_id, "acme-florian", "sup3r-s3cret!", false).await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/lookup?username=acme-florian")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn search_does_not_enumerate_usernames_from_another_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id: acme_id,
                slug: artiferris_domain::organization::OrganizationSlug::parse("acme").unwrap(),
                display_name: "Acme".to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "public-regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("public-regular", "sup3r-s3cret!").await.unwrap();
        state.create_user.execute(acme_id, "acme-florian", "sup3r-s3cret!", false).await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/search?q=flor")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let results: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(results.as_array().unwrap().len(), 0, "must not leak a username from another organization: {results}");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn lookup_cannot_find_a_user_in_another_organization_even_via_that_organizations_own_subdomain(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id: acme_id,
                slug: artiferris_domain::organization::OrganizationSlug::parse("acme").unwrap(),
                display_name: "Acme".to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "public-regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("public-regular", "sup3r-s3cret!").await.unwrap();
        state.create_user.execute(acme_id, "acme-florian", "sup3r-s3cret!", false).await.unwrap();
        let app = build_router(state);

        // The caller spoofs acme's subdomain in `Host`: without the fix, `resolved_org` becomes acme and, the target
        // being in acme, the lookup would succeed.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/lookup?username=acme-florian")
                    .header("authorization", format!("Bearer {token}"))
                    .header("host", "acme.artiferris.localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND, "a caller must not be able to reach another organization's users by spoofing Host");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn search_cannot_enumerate_another_organization_via_that_organizations_own_subdomain(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id: acme_id,
                slug: artiferris_domain::organization::OrganizationSlug::parse("acme").unwrap(),
                display_name: "Acme".to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "public-regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("public-regular", "sup3r-s3cret!").await.unwrap();
        state.create_user.execute(acme_id, "acme-florian", "sup3r-s3cret!", false).await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/search?q=flor")
                    .header("authorization", format!("Bearer {token}"))
                    .header("host", "acme.artiferris.localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let results: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(results.as_array().unwrap().len(), 0, "must not leak a username from another organization via a spoofed Host: {results}");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_still_look_up_a_user_in_another_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id: acme_id,
                slug: artiferris_domain::organization::OrganizationSlug::parse("acme").unwrap(),
                display_name: "Acme".to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        state.create_user.execute(acme_id, "acme-florian", "sup3r-s3cret!", false).await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/users/lookup?username=acme-florian")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn lists_a_users_permissions_with_repository_name_and_format(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let admin_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let member_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "member", "sup3r-s3cret!", false).await.unwrap();
        let repo_id = state.create_repository.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "my-repo", RepositoryFormat::Npm, RepositoryType::Hosted, None, None, None, admin_id).await.unwrap();
        state.grant_permission.execute(member_id, repo_id, Role::Write, admin_id).await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/users/{member_id}/permissions"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let entries: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(entries[0]["repository_id"], repo_id.to_string());
        assert_eq!(entries[0]["repository_name"], "my-repo");
        assert_eq!(entries[0]["format"], "npm");
        assert_eq!(entries[0]["role"], "write");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_admin_cannot_list_another_users_permissions(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let member_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "member", "sup3r-s3cret!", false).await.unwrap();
        let member_token = state.authenticate_user.execute("member", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/users/{member_id}/permissions"))
                    .header("authorization", format!("Bearer {member_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }

    /// An organization admin's reach into a member's grants stops at the member's own organization: grants inside their
    /// personal namespace are theirs alone.
    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn list_user_permissions_does_not_leak_a_targets_personal_project_to_their_org_admin(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();

        let target_id = state.create_user.execute(acme_id, "target-user", "sup3r-s3cret!", false).await.unwrap();
        state.reserve_personal_organization.execute(target_id).await.unwrap();
        state.create_user_project.execute(target_id, "target-secret-lib", RepositoryFormat::Npm, RepositoryType::Hosted).await.unwrap();

        let app = build_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/users/{target_id}/permissions"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let entries: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(entries.as_array().unwrap().len(), 0, "the target's personal-org project must not be visible to their normal org's admin: {entries}");
    }

    /// The counterpart of the leak test: filtering to the target's organization must not over-filter; a grant in the
    /// target's normal organization still shows for that organization's admin.
    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn list_user_permissions_still_shows_the_targets_own_organization_grants(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();

        let target_id = state.create_user.execute(acme_id, "target-user", "sup3r-s3cret!", false).await.unwrap();
        let repo_id =
            state.create_repository.execute(acme_id, "acme-repo", RepositoryFormat::Npm, RepositoryType::Hosted, None, None, None, org_admin_id).await.unwrap();
        state.grant_permission.execute(target_id, repo_id, Role::Write, org_admin_id).await.unwrap();
        state.reserve_personal_organization.execute(target_id).await.unwrap();
        state.create_user_project.execute(target_id, "target-secret-lib", RepositoryFormat::Npm, RepositoryType::Hosted).await.unwrap();

        let app = build_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/users/{target_id}/permissions"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let entries: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entries = entries.as_array().unwrap();
        assert_eq!(entries.len(), 1, "the target's normal-org grant must still be visible: {entries:?}");
        assert_eq!(entries[0]["repository_id"], repo_id.to_string());
        assert_eq!(entries[0]["repository_name"], "acme-repo");
    }

    /// A super-admin keeps seeing everything, personal projects included: the scoping applies only to the
    /// organization-admin path.
    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_still_sees_a_targets_personal_project_in_their_permissions(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();

        let target_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "target-user", "sup3r-s3cret!", false).await.unwrap();
        state.reserve_personal_organization.execute(target_id).await.unwrap();
        state.create_user_project.execute(target_id, "target-secret-lib", RepositoryFormat::Npm, RepositoryType::Hosted).await.unwrap();

        let app = build_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/users/{target_id}/permissions"))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let entries: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entries = entries.as_array().unwrap();
        assert_eq!(entries.len(), 1, "a super-admin must still see the target's personal project: {entries:?}");
        assert_eq!(entries[0]["repository_name"], "target-secret-lib");
    }

    fn set_super_admin_request(token: &str, id: Uuid, is_super_admin: bool) -> Request<Body> {
        Request::builder()
            .method("PUT")
            .uri(format!("/api/users/{id}/super-admin"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(format!(r#"{{"is_super_admin":{is_super_admin}}}"#)))
            .unwrap()
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn super_admin_can_promote_a_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let target_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "regular", "sup3r-s3cret!", false).await.unwrap();
        let app = build_router(state);

        let response = app.oneshot(set_super_admin_request(&admin_token, target_id, true)).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn demoting_the_last_super_admin_is_rejected_with_409(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let admin_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app.oneshot(set_super_admin_request(&admin_token, admin_id, false)).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_admin_cannot_change_super_admin_status(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let target_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "victim", "sup3r-s3cret!", false).await.unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("regular", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app.oneshot(set_super_admin_request(&token, target_id, true)).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }

    /// The invited-into organization follows the request's `Host`, not the calling super-admin's own organization.
    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn inviting_a_user_targets_the_hosts_organization_not_the_callers(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id: acme_id,
                slug: artiferris_domain::organization::OrganizationSlug::parse("acme").unwrap(),
                display_name: "Acme".to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header("content-type", "application/json")
                    .header("host", "acme.artiferris.localhost")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::from(r#"{"email":"acme-admin@example.com","is_super_admin":false,"is_organization_admin":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::CREATED);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let user_id = Uuid::parse_str(json["id"].as_str().unwrap()).unwrap();

        let created = state.users.find_by_id(user_id).await.unwrap().unwrap();
        assert_eq!(created.organization_id, acme_id, "must be invited into the Host's organization, not the caller's own");
        assert!(created.is_organization_admin);
        assert_eq!(json["organization_id"], acme_id.to_string(), "the response must report the organization the user was actually created in");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn listing_users_reports_each_users_organization_id(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id: acme_id,
                slug: artiferris_domain::organization::OrganizationSlug::parse("acme").unwrap(),
                display_name: "Acme".to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        state.create_user.execute(acme_id, "acme-user", "sup3r-s3cret!", false).await.unwrap();
        let admin_token = state.authenticate_user.execute("admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(Request::builder().uri("/api/users").header("authorization", format!("Bearer {admin_token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let acme_user = json.as_array().unwrap().iter().find(|u| u["username"] == "acme-user").unwrap();
        assert_eq!(acme_user["organization_id"], acme_id.to_string());
        let admin = json.as_array().unwrap().iter().find(|u| u["username"] == "admin").unwrap();
        assert_eq!(admin["organization_id"], "00000000-0000-0000-0000-000000000001");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_list_only_their_own_organizations_users(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        state
            .organizations
            .create(&artiferris_domain::organization::Organization {
                id: acme_id,
                slug: artiferris_domain::organization::OrganizationSlug::parse("acme").unwrap(),
                display_name: "Acme".to_string(),
                is_public: false,
                is_personal: false,
                created_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        state.create_user.execute(acme_id, "acme-user", "sup3r-s3cret!", false).await.unwrap();
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "admin", "sup3r-s3cret!", true).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(Request::builder().uri("/api/users").header("authorization", format!("Bearer {org_admin_token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let usernames: Vec<&str> = json.as_array().unwrap().iter().map(|u| u["username"].as_str().unwrap()).collect();
        assert_eq!(usernames.len(), 2, "must see only their own organization's users: {usernames:?}");
        assert!(usernames.contains(&"acme-admin"));
        assert!(usernames.contains(&"acme-user"));
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_regular_member_cannot_list_users(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "regular", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("regular", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(Request::builder().uri("/api/users").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }


    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_get_a_user_in_their_own_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let member_id = state.create_user.execute(acme_id, "acme-user", "sup3r-s3cret!", false).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(Request::builder().uri(format!("/api/users/{member_id}")).header("authorization", format!("Bearer {org_admin_token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["username"], "acme-user");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_get_a_user_in_a_different_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let other_user_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "other-user", "sup3r-s3cret!", false).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(Request::builder().uri(format!("/api/users/{other_user_id}")).header("authorization", format!("Bearer {org_admin_token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND, "must not reveal whether the user exists outside their own organization");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_delete_a_regular_user_in_their_own_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let member_id = state.create_user.execute(acme_id, "acme-user", "sup3r-s3cret!", false).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/users/{member_id}"))
                    .header("authorization", format!("Bearer {org_admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
        assert!(state.users.find_by_id(member_id).await.unwrap().is_none());
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_delete_a_user_in_a_different_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let other_user_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "other-user", "sup3r-s3cret!", false).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/users/{other_user_id}"))
                    .header("authorization", format!("Bearer {org_admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_delete_a_super_admin_even_in_their_own_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let super_admin_in_acme_id = state.create_user.execute(acme_id, "acme-super-admin", "sup3r-s3cret!", true).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/users/{super_admin_in_acme_id}"))
                    .header("authorization", format!("Bearer {org_admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN, "super-admin is a global privilege, not something an organization admin's reach extends to");
        assert!(state.users.find_by_id(super_admin_in_acme_id).await.unwrap().is_some());
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_resend_an_invitation_for_their_own_organizations_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let member_id = state.create_user.execute(acme_id, "acme-user", "sup3r-s3cret!", false).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/users/{member_id}/resend-invitation"))
                    .header("authorization", format!("Bearer {org_admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_ne!(response.status(), axum::http::StatusCode::FORBIDDEN);
        assert_ne!(response.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_resend_an_invitation_for_a_super_admin(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let super_admin_in_acme_id = state.create_user.execute(acme_id, "acme-super-admin", "sup3r-s3cret!", true).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/users/{super_admin_in_acme_id}/resend-invitation"))
                    .header("authorization", format!("Bearer {org_admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_change_super_admin_status_even_for_their_own_organizations_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let member_id = state.create_user.execute(acme_id, "acme-user", "sup3r-s3cret!", false).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app.oneshot(set_super_admin_request(&org_admin_token, member_id, true)).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN, "granting instance-wide super-admin is not an organization-scoped right");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_list_permissions_for_their_own_organizations_user(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let member_id = state.create_user.execute(acme_id, "acme-user", "sup3r-s3cret!", false).await.unwrap();
        let repo_id = state.create_repository.execute(acme_id, "acme-repo", RepositoryFormat::Npm, RepositoryType::Hosted, None, None, None, org_admin_id).await.unwrap();
        state.grant_permission.execute(member_id, repo_id, Role::Write, org_admin_id).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(Request::builder().uri(format!("/api/users/{member_id}/permissions")).header("authorization", format!("Bearer {org_admin_token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json.as_array().unwrap().len(), 1);
        assert_eq!(json[0]["repository_name"], "acme-repo");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_list_permissions_for_a_user_in_a_different_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let acme_id = Uuid::new_v4();
        create_org(&state, acme_id, "acme").await;
        let org_admin_id = state.create_user.execute(acme_id, "acme-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(org_admin_id, true, None).await.unwrap();
        let other_user_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "other-user", "sup3r-s3cret!", false).await.unwrap();
        let org_admin_token = state.authenticate_user.execute("acme-admin", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(Request::builder().uri(format!("/api/users/{other_user_id}/permissions")).header("authorization", format!("Bearer {org_admin_token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
    }
}
