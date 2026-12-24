use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use artiferris_domain::audit::{AdminAuditEvent, AdminAuditRecord, IdentityProviderSummary};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_middleware::AuthUser;
use crate::authz::{require_organization_admin, require_super_admin};
use crate::dto::{application_error_response, ErrorResponse};
use crate::route_access::TokenRefusal;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/organizations", post(create_organization).get(list_organizations))
        .route("/api/organizations/{id}", get(get_organization))
        .route("/api/organizations/{id}/users", get(list_organization_members).post(invite_organization_member))
        .route("/api/organizations/{id}/users/{user_id}/organization-admin", axum::routing::put(set_organization_member_admin))
        .route(
            "/api/organizations/{id}/identity-provider",
            get(get_identity_provider).put(set_identity_provider).delete(clear_identity_provider),
        )
}

#[derive(Deserialize)]
struct CreateOrganizationRequest {
    slug: String,
    display_name: String,
}

#[derive(Serialize)]
struct OrganizationResponse {
    id: Uuid,
    slug: String,
    display_name: String,
    is_public: bool,
}

async fn create_organization(
    State(state): State<AppState>,
    user: AuthUser,
    Json(body): Json<CreateOrganizationRequest>,
) -> Result<(StatusCode, Json<OrganizationResponse>), (StatusCode, Json<ErrorResponse>)> {
    require_super_admin(&user).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    let id = state
        .create_organization
        .execute(&body.slug, &body.display_name)
        .await
        .map_err(|e| application_error_response("failed to create organization", e))?;
    let created = AdminAuditEvent::OrganizationCreated { organization_id: id, slug: body.slug.clone(), display_name: body.display_name.clone() };
    crate::state::record_admin_event(&state, created, Some(user.id)).await;
    Ok((StatusCode::CREATED, Json(OrganizationResponse { id, slug: body.slug, display_name: body.display_name, is_public: false })))
}

async fn list_organizations(State(state): State<AppState>, user: AuthUser) -> Result<Json<Vec<OrganizationResponse>>, (StatusCode, Json<ErrorResponse>)> {
    require_super_admin(&user).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    let all = state.organizations.list_all().await.map_err(|e| application_error_response("failed to list organizations", e.into()))?;
    Ok(Json(
        all.into_iter()
            .filter(|o| !o.is_personal)
            .map(|o| OrganizationResponse { id: o.id, slug: o.slug.as_str().to_string(), display_name: o.display_name, is_public: o.is_public })
            .collect(),
    ))
}

async fn get_organization(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<Json<OrganizationResponse>, (StatusCode, Json<ErrorResponse>)> {
    require_organization_admin(&user, id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    let org = state
        .organizations
        .find_by_id(id)
        .await
        .map_err(|e| application_error_response("failed to get organization", e.into()))?
        .ok_or((StatusCode::NOT_FOUND, Json(ErrorResponse::message("organization not found".to_string()))))?;
    Ok(Json(OrganizationResponse { id: org.id, slug: org.slug.as_str().to_string(), display_name: org.display_name, is_public: org.is_public }))
}

#[derive(Serialize)]
struct OrganizationMemberResponse {
    id: Uuid,
    username: String,
    email: Option<String>,
    is_organization_admin: bool,
    invitation_pending: bool,
}

/// The invited member, and what became of their activation mail.
#[derive(Serialize)]
struct InvitedMemberResponse {
    #[serde(flatten)]
    member: OrganizationMemberResponse,
    #[serde(flatten)]
    mail: crate::dto::InvitationMailResponse,
}

async fn list_organization_members(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<Json<Vec<OrganizationMemberResponse>>, (StatusCode, Json<ErrorResponse>)> {
    require_organization_admin(&user, id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    let members: Vec<_> = state
        .users
        .list_all()
        .await
        .map_err(|e| application_error_response("failed to list organization members", e.into()))?
        .into_iter()
        .filter(|u| u.organization_id == id)
        .collect();
    let member_ids: Vec<Uuid> = members.iter().map(|u| u.id).collect();
    let pending = state
        .user_invitations
        .list_pending_user_ids(&member_ids)
        .await
        .map_err(|e| application_error_response("failed to list pending invitations", e.into()))?;
    Ok(Json(
        members
            .into_iter()
            .map(|u| OrganizationMemberResponse { invitation_pending: pending.contains(&u.id), id: u.id, username: u.username.as_str().to_string(), email: u.email, is_organization_admin: u.is_organization_admin })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct InviteOrganizationMemberRequest {
    email: String,
    #[serde(default)]
    is_organization_admin: bool,
}

async fn invite_organization_member(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<InviteOrganizationMemberRequest>,
) -> Result<(StatusCode, Json<InvitedMemberResponse>), (StatusCode, Json<ErrorResponse>)> {
    require_organization_admin(&user, id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    if body.is_organization_admin {
        user.require_session().map_err(TokenRefusal::into_error)?;
    }
    // is_super_admin is never read from this request — an org-scoped invite can never grant it.
    let delivery = state
        .invite_user
        .execute(id, body.is_organization_admin, &body.email, false, user.id)
        .await
        .map_err(|e| application_error_response("failed to invite organization member", e))?;
    let member_id = delivery.user_id;
    let invited = state.users.find_by_id(member_id).await.ok().flatten().ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse::message("internal error".to_string()))))?;
    Ok((
        StatusCode::CREATED,
        Json(InvitedMemberResponse {
            member: OrganizationMemberResponse { id: member_id, username: invited.username.as_str().to_string(), email: Some(body.email), is_organization_admin: body.is_organization_admin, invitation_pending: true },
            mail: delivery.undelivered.into(),
        }),
    ))
}

#[derive(Deserialize)]
struct SetOrganizationMemberAdminRequest {
    is_organization_admin: bool,
}

async fn set_organization_member_admin(
    State(state): State<AppState>,
    user: AuthUser,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<SetOrganizationMemberAdminRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    require_organization_admin(&user, id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    let not_found = || (StatusCode::NOT_FOUND, Json(ErrorResponse::message("user not found".to_string())));
    let target = state
        .users
        .find_by_id(user_id)
        .await
        .map_err(|e| application_error_response("failed to look up organization member", e.into()))?
        .ok_or_else(not_found)?;
    if target.organization_id != id {
        // Same privacy stance as require_same_organization: don't confirm this user exists in a different organization.
        return Err(not_found());
    }
    // Same carve-out as delete_user and resend_invitation: a super-admin is a global account, not the organization admin's to touch.
    if target.is_super_admin && !user.is_super_admin {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse::message("forbidden".to_string()))));
    }
    // Only a change that actually flips the flag is recorded.
    let audit = (target.is_organization_admin != body.is_organization_admin).then(|| {
        let event = if body.is_organization_admin {
            AdminAuditEvent::OrganizationAdminGranted { user_id, organization_id: id }
        } else {
            AdminAuditEvent::OrganizationAdminRevoked { user_id, organization_id: id }
        };
        AdminAuditRecord { event, actor_id: Some(user.id) }
    });
    state
        .set_organization_admin
        .execute(user_id, body.is_organization_admin, audit.as_ref())
        .await
        .map_err(|e| application_error_response("failed to update organization admin status", e))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_identity_provider(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    require_organization_admin(&user, id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    let config = match state.identity_providers.get(id).await {
        Ok(config) => config,
        Err(artiferris_domain::error::DomainError::SecretUnreadable(_)) => {
            return Ok(Json(serde_json::json!({
                "type": null,
                "secret_unreadable": true,
                "error": "the stored secret cannot be read with this server's SECRETS_ENCRYPTION_KEY; configure the provider again",
            })));
        }
        Err(e) => return Err(application_error_response("failed to get identity provider", e.into())),
    };
    let body = match config {
        None => serde_json::json!({ "type": null }),
        Some(artiferris_domain::sso::IdentityProviderConfig::Ldap(ldap)) => serde_json::json!({
            "type": "ldap",
            "server_url": ldap.server_url,
            "bind_dn": ldap.bind_dn,
            "bind_password_set": true,
            "user_search_base": ldap.user_search_base,
            "user_search_filter": ldap.user_search_filter,
            "email_attribute": ldap.email_attribute,
        }),
        Some(artiferris_domain::sso::IdentityProviderConfig::Oidc(oidc)) => serde_json::json!({
            "type": "oidc",
            "issuer_url": oidc.issuer_url,
            "client_id": oidc.client_id,
            "client_secret_set": true,
        }),
    };
    Ok(Json(body))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SetIdentityProviderRequest {
    Ldap {
        server_url: String,
        bind_dn: String,
        /// Omitted (or absent) means "keep the existing password" — only meaningful when a configuration of the same type already exists; required on first-time setup.
        #[serde(default)]
        bind_password: Option<String>,
        user_search_base: String,
        user_search_filter: String,
        email_attribute: String,
    },
    Oidc {
        issuer_url: String,
        client_id: String,
        /// Omitted (or absent) means "keep the existing secret" — only meaningful when a configuration of the same type already exists; required on first-time setup.
        #[serde(default)]
        client_secret: Option<String>,
    },
}

async fn previous_identity_provider(state: &AppState, organization_id: Uuid) -> Option<IdentityProviderSummary> {
    match state.identity_providers.get(organization_id).await {
        Ok(config) => config.as_ref().map(IdentityProviderSummary::from),
        Err(e) => {
            tracing::warn!("failed to read the previous identity provider for the audit entry: {e}");
            None
        }
    }
}

const KEPT_SECRET_DESTINATION_CHANGED_LDAP: &str = "re-enter the bind password when changing the server URL or the bind DN";
const KEPT_SECRET_DESTINATION_CHANGED_OIDC: &str = "re-enter the client secret when changing the issuer URL or the client id";

fn bad_request(message: &str) -> (StatusCode, Json<ErrorResponse>) {
    (StatusCode::BAD_REQUEST, Json(ErrorResponse::message(message.to_string())))
}

/// Hosts and DNs compare without regard to case; a stored secret is only kept for the destination it was entered for.
fn same_text(stored: &str, requested: &str) -> bool {
    stored.trim().eq_ignore_ascii_case(requested.trim())
}

async fn load_existing_identity_provider(state: &AppState, organization_id: Uuid) -> Result<Option<artiferris_domain::sso::IdentityProviderConfig>, (StatusCode, Json<ErrorResponse>)> {
    match state.identity_providers.get(organization_id).await {
        Ok(existing) => Ok(existing),
        Err(artiferris_domain::error::DomainError::SecretUnreadable(_)) => Err(bad_request("the stored secret cannot be read by this server; enter it again")),
        Err(e) => Err(application_error_response("failed to load existing identity provider", e.into())),
    }
}

async fn set_identity_provider(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<SetIdentityProviderRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    require_organization_admin(&user, id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;

    let secret_changed = match &body {
        SetIdentityProviderRequest::Ldap { bind_password, .. } => bind_password.as_deref().is_some_and(|secret| !secret.trim().is_empty()),
        SetIdentityProviderRequest::Oidc { client_secret, .. } => client_secret.as_deref().is_some_and(|secret| !secret.trim().is_empty()),
    };
    let config = match body {
        SetIdentityProviderRequest::Ldap { server_url, bind_dn, bind_password, user_search_base, user_search_filter, email_attribute } => {
            let bind_password = match bind_password {
                Some(password) if !password.trim().is_empty() => password,
                _ => {
                    let existing = load_existing_identity_provider(&state, id).await?;
                    match existing {
                        Some(artiferris_domain::sso::IdentityProviderConfig::Ldap(ldap)) => {
                            if !same_text(&ldap.server_url, &server_url) || !same_text(&ldap.bind_dn, &bind_dn) {
                                return Err(bad_request(KEPT_SECRET_DESTINATION_CHANGED_LDAP));
                            }
                            ldap.bind_password
                        }
                        _ => return Err(bad_request("bind_password is required when configuring LDAP for the first time")),
                    }
                }
            };
            if server_url.trim().is_empty() || bind_dn.trim().is_empty() || user_search_base.trim().is_empty() || user_search_filter.trim().is_empty() || email_attribute.trim().is_empty() {
                return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse::message("all LDAP fields except bind_password (when updating) are required".to_string()))));
            }
            if !(server_url.starts_with("ldaps://") || server_url.starts_with("ldap://")) {
                return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse::message("server_url must start with ldaps:// or ldap:// (ldap:// is upgraded with StartTLS)".to_string()))));
            }
            artiferris_domain::sso::IdentityProviderConfig::Ldap(artiferris_domain::sso::LdapConfig { server_url, bind_dn, bind_password, user_search_base, user_search_filter, email_attribute })
        }
        SetIdentityProviderRequest::Oidc { issuer_url, client_id, client_secret } => {
            let client_secret = match client_secret {
                Some(secret) if !secret.trim().is_empty() => secret,
                _ => {
                    let existing = load_existing_identity_provider(&state, id).await?;
                    match existing {
                        Some(artiferris_domain::sso::IdentityProviderConfig::Oidc(oidc)) => {
                            if !same_text(oidc.issuer_url.trim_end_matches('/'), issuer_url.trim_end_matches('/')) || oidc.client_id.trim() != client_id.trim() {
                                return Err(bad_request(KEPT_SECRET_DESTINATION_CHANGED_OIDC));
                            }
                            oidc.client_secret
                        }
                        _ => return Err(bad_request("client_secret is required when configuring OIDC for the first time")),
                    }
                }
            };
            if issuer_url.trim().is_empty() || client_id.trim().is_empty() {
                return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse::message("issuer_url and client_id are required".to_string()))));
            }
            artiferris_domain::sso::IdentityProviderConfig::Oidc(artiferris_domain::sso::OidcConfig { issuer_url, client_id, client_secret })
        }
    };
    // Best effort: an unreadable stored config must stay replaceable.
    let before = previous_identity_provider(&state, id).await;
    let audit = AdminAuditRecord { event: AdminAuditEvent::IdentityProviderSet { organization_id: id, before, after: IdentityProviderSummary::from(&config), secret_changed }, actor_id: Some(user.id) };
    state.identity_providers.set(id, &config, Some(&audit)).await.map_err(|e| application_error_response("failed to set identity provider", e.into()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn clear_identity_provider(State(state): State<AppState>, user: AuthUser, Path(id): Path<Uuid>) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    require_organization_admin(&user, id).map_err(|status| (status, Json(ErrorResponse::message("forbidden".to_string()))))?;
    let before = previous_identity_provider(&state, id).await;
    let audit = AdminAuditRecord { event: AdminAuditEvent::IdentityProviderCleared { organization_id: id, before }, actor_id: Some(user.id) };
    state.identity_providers.clear(id, Some(&audit)).await.map_err(|e| application_error_response("failed to clear identity provider", e.into()))?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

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

    async fn bearer(state: &AppState, organization_id: uuid::Uuid, username: &str, password: &str, is_super_admin: bool) -> String {
        state.create_user.execute(organization_id, username, password, is_super_admin).await.unwrap();
        state.authenticate_user.execute(username, password).await.unwrap()
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_create_an_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/organizations")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"slug":"acme","display_name":"Acme Corp"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_super_admin_cannot_create_an_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "regular", "sup3r-s3cret!", false).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/organizations")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"slug":"acme","display_name":"Acme Corp"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_list_organizations(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(Request::builder().uri("/api/organizations").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let public = json.as_array().unwrap().iter().find(|o| o["slug"] == "public").unwrap();
        assert_eq!(public["is_public"], true, "the seeded public organization must report is_public so clients can pick a sane default filter");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn creating_an_organization_never_reports_it_as_public(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/organizations")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"slug":"acme","display_name":"Acme"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["is_public"], false);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_super_admin_cannot_list_organizations(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "regular", "sup3r-s3cret!", false).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(Request::builder().uri("/api/organizations").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_get_any_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let acme_id = state.create_organization.execute("acme", "Acme Corp").await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(Request::builder().uri(format!("/api/organizations/{acme_id}")).header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["slug"], "acme");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_get_their_own_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let admin_id = state.create_user.execute(public_org.id, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(admin_id, true, None).await.unwrap();
        let token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{}", public_org.id))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_regular_member_cannot_get_their_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "regular", "sup3r-s3cret!", false).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{}", public_org.id))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_of_a_different_organization_gets_not_found_for_get_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let acme_id = state.create_organization.execute("acme", "Acme Corp").await.unwrap();
        let admin_id = state.create_user.execute(public_org.id, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(admin_id, true, None).await.unwrap();
        let token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = crate::build_router(state);

        let response = app
            .oneshot(Request::builder().uri(format!("/api/organizations/{acme_id}")).header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn getting_an_unconfigured_organizations_identity_provider_returns_no_type(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["type"].is_null());
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_configure_ldap_for_any_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state.clone());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(
                        r#"{"type":"ldap","server_url":"ldap://dc.corp.example:389","bind_dn":"cn=service,dc=corp,dc=example","bind_password":"s3cret!","user_search_base":"ou=people,dc=corp,dc=example","user_search_filter":"(uid={username})","email_attribute":"mail"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let get_response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(get_response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["type"], "ldap");
        assert_eq!(json["server_url"], "ldap://dc.corp.example:389");
        assert_eq!(json["bind_password_set"], true);
        assert!(json.get("bind_password").is_none(), "the secret must never be echoed back");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_ldap_server_url_with_a_scheme_other_than_ldap_or_ldaps_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(
                        r#"{"type":"ldap","server_url":"dc.corp.example:389","bind_dn":"cn=service,dc=corp,dc=example","bind_password":"s3cret!","user_search_base":"ou=people,dc=corp,dc=example","user_search_filter":"(uid={username})","email_attribute":"mail"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.identity_providers.get(public_org.id).await.unwrap(), None);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_configure_oidc_for_any_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state.clone());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"type":"oidc","issuer_url":"https://accounts.example.com","client_id":"artiferris","client_secret":"s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let get_response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(get_response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["type"], "oidc");
        assert_eq!(json["issuer_url"], "https://accounts.example.com");
        assert_eq!(json["client_secret_set"], true);
        assert!(json.get("client_secret").is_none(), "the secret must never be echoed back");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn configuring_oidc_replaces_an_existing_ldap_configuration(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        state
            .identity_providers
            .set(
                public_org.id,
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
        let app = crate::build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"type":"oidc","issuer_url":"https://accounts.example.com","client_id":"artiferris","client_secret":"s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let stored = state.identity_providers.get(public_org.id).await.unwrap();
        assert!(matches!(stored, Some(artiferris_domain::sso::IdentityProviderConfig::Oidc(_))), "the old LDAP config must be fully replaced, not merged");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn configuring_oidc_without_a_client_secret_on_first_setup_fails(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"type":"oidc","issuer_url":"https://accounts.example.com","client_id":"artiferris"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_admin_cannot_configure_ldap(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "regular", "sup3r-s3cret!", false).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(
                        r#"{"type":"ldap","server_url":"ldap://dc.corp.example:389","bind_dn":"cn=service,dc=corp,dc=example","bind_password":"s3cret!","user_search_base":"ou=people,dc=corp,dc=example","user_search_filter":"(uid={username})","email_attribute":"mail"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn clearing_removes_the_configuration(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        state
            .identity_providers
            .set(
                public_org.id,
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
        let app = crate::build_router(state.clone());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/organizations/{}/identity-provider", public_org.id))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        assert_eq!(state.identity_providers.get(public_org.id).await.unwrap(), None);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_list_any_organizations_members(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let acme_id = state.create_organization.execute("acme", "Acme Corp").await.unwrap();
        state.create_user.execute(acme_id, "acme-member", "sup3r-s3cret!", false).await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{acme_id}/users"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let members = json.as_array().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0]["username"], "acme-member");
        assert_eq!(members[0]["is_organization_admin"], false);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_regular_member_cannot_list_their_organizations_members(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "regular", "sup3r-s3cret!", false).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{}/users", public_org.id))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_list_their_own_organizations_members(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let admin_id = state.create_user.execute(public_org.id, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(admin_id, true, None).await.unwrap();
        let token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = crate::build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{}/users", public_org.id))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_of_a_different_organization_gets_not_found(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let acme_id = state.create_organization.execute("acme", "Acme Corp").await.unwrap();
        let admin_id = state.create_user.execute(public_org.id, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(admin_id, true, None).await.unwrap();
        let token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/organizations/{acme_id}/users"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_invite_a_member_into_their_own_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let admin_id = state.create_user.execute(public_org.id, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(admin_id, true, None).await.unwrap();
        let token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = crate::build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/organizations/{}/users", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"email":"newmember@example.com","is_organization_admin":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let created = state.users.find_by_email("newmember@example.com").await.unwrap().unwrap();
        assert_eq!(created.organization_id, public_org.id);
        assert!(!created.is_super_admin, "an org-scoped invite must never grant super-admin");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn inviting_a_member_ignores_a_forged_is_super_admin_field(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let admin_id = state.create_user.execute(public_org.id, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(admin_id, true, None).await.unwrap();
        let token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = crate::build_router(state.clone());

        // is_super_admin isn't part of the request DTO — sending it anyway must be silently ignored, not deserialization-error, and must never apply.
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/organizations/{}/users", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"email":"sneaky@example.com","is_organization_admin":false,"is_super_admin":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let created = state.users.find_by_email("sneaky@example.com").await.unwrap().unwrap();
        assert!(!created.is_super_admin);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_can_promote_a_member_of_their_own_organization(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let admin_id = state.create_user.execute(public_org.id, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(admin_id, true, None).await.unwrap();
        let member_id = state.create_user.execute(public_org.id, "member", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let app = crate::build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/users/{member_id}/organization-admin", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"is_organization_admin":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(state.users.find_by_id(member_id).await.unwrap().unwrap().is_organization_admin);
    }

    fn set_admin_request(organization_id: Uuid, target_id: Uuid, token: &str, is_organization_admin: bool) -> Request<Body> {
        Request::builder()
            .method("PUT")
            .uri(format!("/api/organizations/{organization_id}/users/{target_id}/organization-admin"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(format!(r#"{{"is_organization_admin":{is_organization_admin}}}"#)))
            .unwrap()
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_organization_admin_cannot_change_a_super_admins_admin_flag(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let admin_id = state.create_user.execute(public_org.id, "org-admin", "sup3r-s3cret!", false).await.unwrap();
        state.users.set_organization_admin(admin_id, true, None).await.unwrap();
        let token = state.authenticate_user.execute("org-admin", "sup3r-s3cret!").await.unwrap();
        let super_admin_id = state.create_user.execute(public_org.id, "root", "sup3r-s3cret!", true).await.unwrap();
        state.users.set_organization_admin(super_admin_id, true, None).await.unwrap();
        let root_token = state.authenticate_user.execute("root", "sup3r-s3cret!").await.unwrap();
        let app = crate::build_router(state.clone());

        let response = app.clone().oneshot(set_admin_request(public_org.id, super_admin_id, &token, false)).await.unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let target = state.users.find_by_id(super_admin_id).await.unwrap().unwrap();
        assert!(target.is_organization_admin, "the flag must be untouched");
        let me = app.oneshot(Request::builder().uri("/api/me").header("authorization", format!("Bearer {root_token}")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(me.status(), StatusCode::OK, "the super-admin must not have been logged out");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_super_admin_can_still_change_another_super_admins_admin_flag(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "root", "sup3r-s3cret!", true).await;
        let other_id = state.create_user.execute(public_org.id, "other-root", "sup3r-s3cret!", true).await.unwrap();
        state.users.set_organization_admin(other_id, true, None).await.unwrap();
        let app = crate::build_router(state.clone());

        let response = app.oneshot(set_admin_request(public_org.id, other_id, &token, false)).await.unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(!state.users.find_by_id(other_id).await.unwrap().unwrap().is_organization_admin);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn promoting_a_member_of_a_different_organization_is_not_found(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let acme_id = state.create_organization.execute("acme", "Acme Corp").await.unwrap();
        let outsider_id = state.create_user.execute(acme_id, "outsider", "sup3r-s3cret!", false).await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/users/{outsider_id}/organization-admin", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"is_organization_admin":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!state.users.find_by_id(outsider_id).await.unwrap().unwrap().is_organization_admin);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_regular_member_cannot_promote_anyone(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let member_id = state.create_user.execute(public_org.id, "member", "sup3r-s3cret!", false).await.unwrap();
        let token = bearer(&state, public_org.id, "regular", "sup3r-s3cret!", false).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{}/users/{member_id}/organization-admin", public_org.id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"is_organization_admin":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn listing_organizations_excludes_personal_ones(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        // Inserted directly against the repository port, since create_organization never sets is_personal.
        let personal = artiferris_domain::organization::Organization {
            id: Uuid::new_v4(),
            slug: artiferris_domain::organization::OrganizationSlug::parse("u-alice").unwrap(),
            display_name: "alice".to_string(),
            is_public: false,
            is_personal: true,
            created_at: time::OffsetDateTime::now_utc(),
        };
        state.organizations.create(&personal).await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        let app = crate::build_router(state);

        let response = app
            .oneshot(Request::builder().uri("/api/organizations").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let orgs = json.as_array().unwrap();
        assert!(orgs.iter().any(|o| o["slug"] == "public"), "non-personal organizations must still be listed");
        assert!(orgs.iter().all(|o| o["slug"] != "u-alice"), "a personal organization must never appear in the listing");
    }

    const LDAP_BODY_WITHOUT_SECRET: &str = r#"{"type":"ldap","server_url":"ldaps://dc.corp.example:636","bind_dn":"cn=service,dc=corp,dc=example","user_search_base":"ou=people,dc=corp,dc=example","user_search_filter":"(uid={username})","email_attribute":"mail"}"#;

    async fn put_identity_provider(app: &axum::Router, token: &str, organization_id: Uuid, body: &str) -> (StatusCode, String) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/organizations/{organization_id}/identity-provider"))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        (status, String::from_utf8(axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap())
    }

    async fn seeded_ldap(state: &AppState, organization_id: Uuid) {
        state
            .identity_providers
            .set(
                organization_id,
                &artiferris_domain::sso::IdentityProviderConfig::Ldap(artiferris_domain::sso::LdapConfig {
                    server_url: "ldaps://dc.corp.example:636".to_string(),
                    bind_dn: "cn=service,dc=corp,dc=example".to_string(),
                    bind_password: "the-real-bind-password".to_string(),
                    user_search_base: "ou=people,dc=corp,dc=example".to_string(),
                    user_search_filter: "(uid={username})".to_string(),
                    email_attribute: "mail".to_string(),
                }),
                None,
            )
            .await
            .unwrap();
    }

    async fn stored_ldap_password(state: &AppState, organization_id: Uuid) -> String {
        match state.identity_providers.get(organization_id).await.unwrap() {
            Some(artiferris_domain::sso::IdentityProviderConfig::Ldap(ldap)) => ldap.bind_password,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_kept_ldap_bind_password_is_refused_when_the_server_or_bind_dn_changes(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        seeded_ldap(&state, public_org.id).await;
        let app = crate::build_router(state.clone());

        for changed in [
            LDAP_BODY_WITHOUT_SECRET.replace("dc.corp.example:636", "attacker.example.net:636"),
            LDAP_BODY_WITHOUT_SECRET.replace("cn=service", "cn=someone-else"),
        ] {
            let (status, body) = put_identity_provider(&app, &token, public_org.id, &changed).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body.contains("re-enter the bind password"), "got: {body}");
        }
        assert_eq!(stored_ldap_password(&state, public_org.id).await, "the-real-bind-password");
        let untouched = state.identity_providers.get(public_org.id).await.unwrap();
        assert!(matches!(untouched, Some(artiferris_domain::sso::IdentityProviderConfig::Ldap(ldap)) if ldap.server_url == "ldaps://dc.corp.example:636"));
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_kept_ldap_bind_password_still_works_for_the_same_server_and_a_new_one_moves_with_a_new_server(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        seeded_ldap(&state, public_org.id).await;
        let app = crate::build_router(state.clone());

        let same_server_other_case = LDAP_BODY_WITHOUT_SECRET.replace("dc.corp.example:636", "DC.Corp.Example:636").replace("(uid={username})", "(sAMAccountName={username})");
        let (status, _) = put_identity_provider(&app, &token, public_org.id, &same_server_other_case).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(stored_ldap_password(&state, public_org.id).await, "the-real-bind-password");

        let moved = LDAP_BODY_WITHOUT_SECRET.replace("dc.corp.example:636", "dc2.corp.example:636").replace("\"type\":\"ldap\"", "\"type\":\"ldap\",\"bind_password\":\"typed-again\"");
        let (status, _) = put_identity_provider(&app, &token, public_org.id, &moved).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(stored_ldap_password(&state, public_org.id).await, "typed-again");
    }

    async fn seeded_oidc(state: &AppState, organization_id: Uuid) {
        state
            .identity_providers
            .set(
                organization_id,
                &artiferris_domain::sso::IdentityProviderConfig::Oidc(artiferris_domain::sso::OidcConfig {
                    issuer_url: "https://accounts.example.com".to_string(),
                    client_id: "artiferris".to_string(),
                    client_secret: "the-real-client-secret".to_string(),
                }),
                None,
            )
            .await
            .unwrap();
    }

    async fn stored_oidc_secret(state: &AppState, organization_id: Uuid) -> String {
        match state.identity_providers.get(organization_id).await.unwrap() {
            Some(artiferris_domain::sso::IdentityProviderConfig::Oidc(oidc)) => oidc.client_secret,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_kept_oidc_client_secret_is_refused_when_the_issuer_or_client_id_changes(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        seeded_oidc(&state, public_org.id).await;
        let app = crate::build_router(state.clone());

        for changed in [
            r#"{"type":"oidc","issuer_url":"https://attacker.example.net","client_id":"artiferris"}"#,
            r#"{"type":"oidc","issuer_url":"https://accounts.example.com","client_id":"another-client"}"#,
        ] {
            let (status, body) = put_identity_provider(&app, &token, public_org.id, changed).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body.contains("re-enter the client secret"), "got: {body}");
        }
        assert_eq!(stored_oidc_secret(&state, public_org.id).await, "the-real-client-secret");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_kept_oidc_client_secret_still_works_for_the_same_issuer_and_a_new_one_moves_with_a_new_issuer(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        seeded_oidc(&state, public_org.id).await;
        let app = crate::build_router(state.clone());

        let (status, _) = put_identity_provider(&app, &token, public_org.id, r#"{"type":"oidc","issuer_url":"https://Accounts.Example.com/","client_id":"artiferris"}"#).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(stored_oidc_secret(&state, public_org.id).await, "the-real-client-secret");

        let (status, _) = put_identity_provider(&app, &token, public_org.id, r#"{"type":"oidc","issuer_url":"https://login.example.org","client_id":"artiferris","client_secret":"typed-again"}"#).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(stored_oidc_secret(&state, public_org.id).await, "typed-again");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_identity_provider_whose_secret_cannot_be_read_is_reported_as_such_and_can_be_replaced(pool: sqlx::PgPool) {
        let state = AppState::build(pool.clone(), &test_config());
        let public_org = state.organizations.find_public().await.unwrap();
        let token = bearer(&state, public_org.id, "admin", "sup3r-s3cret!", true).await;
        seeded_oidc(&state, public_org.id).await;
        // Sealed by a server with another SECRETS_ENCRYPTION_KEY.
        sqlx::query("UPDATE organization_identity_providers SET config = jsonb_set(config, '{client_secret_encrypted}', to_jsonb($1::text))")
            .bind(format!("af1.00000000.{}", "ab".repeat(40)))
            .execute(&pool)
            .await
            .unwrap();
        let app = crate::build_router(state.clone());

        let read = app
            .clone()
            .oneshot(Request::builder().uri(format!("/api/organizations/{}/identity-provider", public_org.id)).header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(read.status(), StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(read.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(json["secret_unreadable"], true);
        assert!(json.get("client_secret_set").is_none());

        let (status, body) = put_identity_provider(&app, &token, public_org.id, r#"{"type":"oidc","issuer_url":"https://accounts.example.com","client_id":"artiferris"}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("enter it again"), "got: {body}");

        let (status, _) = put_identity_provider(&app, &token, public_org.id, r#"{"type":"oidc","issuer_url":"https://accounts.example.com","client_id":"artiferris","client_secret":"fresh"}"#).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(stored_oidc_secret(&state, public_org.id).await, "fresh");
    }
}
