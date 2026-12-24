use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use artiferris_application::error::ApplicationError;
use artiferris_domain::audit::{MfaMethod, SecurityAuditRecord, SecurityEvent};
use serde::{Deserialize, Serialize};

use crate::auth_middleware::AuthUser;
use crate::dto::{application_error_response, ErrorResponse};
use crate::state::AppState;
use axum::extract::State;

fn throttled_response() -> (StatusCode, Json<ErrorResponse>) {
    (StatusCode::TOO_MANY_REQUESTS, Json(ErrorResponse::message("too many failed attempts, try again later".to_string())))
}

/// Like a password change, this ends every session, the caller's included.
async fn revoke_sessions(state: &AppState, user: &AuthUser) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    state.revoke_user_sessions.execute(user.id, None).await.map_err(|e| application_error_response("failed to revoke sessions", e))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/me/mfa", get(get_mfa_status))
        .route("/api/me/mfa/totp/enroll", axum::routing::post(enroll_totp))
        .route("/api/me/mfa/totp/confirm", axum::routing::post(confirm_totp))
        .route("/api/me/mfa/totp", axum::routing::delete(disable_totp))
        .route("/api/me/mfa/backup-codes/regenerate", axum::routing::post(regenerate_backup_codes))
        .route("/api/me/mfa/passkey", get(list_passkeys))
        .route("/api/me/mfa/passkey/register/start", axum::routing::post(start_passkey_registration))
        .route("/api/me/mfa/passkey/register/finish", axum::routing::post(finish_passkey_registration))
        .route("/api/me/mfa/passkey/{id}", axum::routing::delete(delete_passkey))
}

#[derive(Serialize)]
struct MfaStatusResponse {
    totp_enabled: bool,
    backup_codes_remaining: i64,
    passkey_count: i64,
}

async fn get_mfa_status(State(state): State<AppState>, user: AuthUser) -> Result<Json<MfaStatusResponse>, (StatusCode, Json<ErrorResponse>)> {
    let status = state.get_mfa_status.execute(user.id).await.map_err(|e| application_error_response("failed to get MFA status", e))?;
    Ok(Json(MfaStatusResponse { totp_enabled: status.totp_enabled, backup_codes_remaining: status.backup_codes_remaining, passkey_count: status.passkey_count }))
}

#[derive(Serialize)]
struct TotpEnrollmentResponse {
    secret: String,
    otpauth_url: String,
}

async fn enroll_totp(State(state): State<AppState>, user: AuthUser, Json(body): Json<CurrentPasswordRequest>) -> Result<Json<TotpEnrollmentResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (max_attempts, window) = crate::routes::auth::throttle_limits_for_organization(&state, user.organization_id).await;
    let throttle_key = manage_throttle_key(user.id);
    if !state.login_throttle.reserve(&throttle_key, max_attempts, window) {
        return Err(throttled_response());
    }
    match state.enroll_totp.execute(user.id, &user.username, Some(&body.current_password)).await {
        Ok(enrollment) => {
            state.login_throttle.clear(&throttle_key);
            Ok(Json(TotpEnrollmentResponse { secret: enrollment.secret_base32, otpauth_url: enrollment.otpauth_url }))
        }
        Err(e) => {
            if !matches!(e, ApplicationError::InvalidCredentials) {
                state.login_throttle.release(&throttle_key);
            }
            Err(application_error_response("failed to enroll TOTP", e))
        }
    }
}

#[derive(Deserialize)]
struct ConfirmTotpRequest {
    code: String,
}

#[derive(Serialize)]
struct BackupCodesResponse {
    backup_codes: Vec<String>,
}

async fn confirm_totp(State(state): State<AppState>, user: AuthUser, Json(body): Json<ConfirmTotpRequest>) -> Result<Json<BackupCodesResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (max_attempts, window) = crate::routes::auth::throttle_limits_for_organization(&state, user.organization_id).await;
    let throttle_key = manage_throttle_key(user.id);
    if !state.login_throttle.reserve(&throttle_key, max_attempts, window) {
        return Err(throttled_response());
    }
    match state.confirm_totp.execute(user.id, &user.username, &body.code).await {
        Ok(codes) => {
            state.login_throttle.clear(&throttle_key);
            crate::state::record_security_event(&state, SecurityEvent::MfaEnabled { user_id: user.id, organization_id: user.organization_id, method: MfaMethod::Totp }, Some(user.id)).await;
            Ok(Json(BackupCodesResponse { backup_codes: codes }))
        }
        Err(e) => {
            if !matches!(e, ApplicationError::InvalidMfaCode) {
                state.login_throttle.release(&throttle_key);
            }
            Err(application_error_response("failed to confirm TOTP", e))
        }
    }
}

#[derive(Deserialize)]
struct CurrentPasswordRequest {
    current_password: String,
}

/// Distinct from `/api/auth/login` and `/api/me/password`'s bare-username key, so a stolen bearer token can't lock the real user out of login. Reserved before the password check, so parallel guesses can't all slip under the limit.
pub(crate) fn manage_throttle_key(user_id: uuid::Uuid) -> String {
    format!("mfa-manage:{user_id}")
}

async fn disable_totp(State(state): State<AppState>, user: AuthUser, Json(body): Json<CurrentPasswordRequest>) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let (max_attempts, window) = crate::routes::auth::throttle_limits_for_organization(&state, user.organization_id).await;
    let throttle_key = manage_throttle_key(user.id);
    if !state.login_throttle.reserve(&throttle_key, max_attempts, window) {
        return Err(throttled_response());
    }
    match state.disable_totp.execute(user.id, &body.current_password).await {
        Ok(()) => {
            state.login_throttle.clear(&throttle_key);
            revoke_sessions(&state, &user).await?;
            crate::state::record_security_event(&state, SecurityEvent::MfaDisabled { user_id: user.id, organization_id: user.organization_id, method: MfaMethod::Totp }, Some(user.id)).await;
            Ok(StatusCode::NO_CONTENT)
        }
        Err(e) => {
            if !matches!(e, ApplicationError::InvalidCredentials) {
                state.login_throttle.release(&throttle_key);
            }
            Err(application_error_response("failed to disable TOTP", e))
        }
    }
}

async fn regenerate_backup_codes(
    State(state): State<AppState>,
    user: AuthUser,
    Json(body): Json<CurrentPasswordRequest>,
) -> Result<Json<BackupCodesResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (max_attempts, window) = crate::routes::auth::throttle_limits_for_organization(&state, user.organization_id).await;
    let throttle_key = manage_throttle_key(user.id);
    if !state.login_throttle.reserve(&throttle_key, max_attempts, window) {
        return Err(throttled_response());
    }
    let audit = SecurityAuditRecord { event: SecurityEvent::BackupCodesRegenerated { user_id: user.id, organization_id: user.organization_id }, actor_id: Some(user.id) };
    match state.regenerate_backup_codes.execute(user.id, &body.current_password, Some(&audit)).await {
        Ok(codes) => {
            state.login_throttle.clear(&throttle_key);
            revoke_sessions(&state, &user).await?;
            Ok(Json(BackupCodesResponse { backup_codes: codes }))
        }
        Err(e) => {
            if !matches!(e, ApplicationError::InvalidCredentials) {
                state.login_throttle.release(&throttle_key);
            }
            Err(application_error_response("failed to regenerate backup codes", e))
        }
    }
}

#[derive(Serialize)]
struct PasskeySummaryResponse {
    id: uuid::Uuid,
    name: String,
    #[serde(with = "artiferris_domain::rfc3339")]
    created_at: time::OffsetDateTime,
    #[serde(with = "artiferris_domain::rfc3339::option")]
    last_used_at: Option<time::OffsetDateTime>,
}

impl From<artiferris_application::use_cases::webauthn::PasskeySummary> for PasskeySummaryResponse {
    fn from(p: artiferris_application::use_cases::webauthn::PasskeySummary) -> Self {
        Self { id: p.id, name: p.name, created_at: p.created_at, last_used_at: p.last_used_at }
    }
}

async fn list_passkeys(State(state): State<AppState>, user: AuthUser) -> Result<Json<Vec<PasskeySummaryResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let passkeys = state.list_passkeys.execute(user.id).await.map_err(|e| application_error_response("failed to list passkeys", e))?;
    Ok(Json(passkeys.into_iter().map(PasskeySummaryResponse::from).collect()))
}

#[derive(Serialize)]
struct PasskeyRegistrationStartResponse {
    challenge_id: uuid::Uuid,
    public_key: webauthn_rs_proto::PublicKeyCredentialCreationOptions,
}

/// Unwraps `CreationChallengeResponse` to its inner `public_key` (it serializes to `{"publicKey": {...}}`, which would
/// double-nest here). Requires the current password, like `enroll_totp`: this step starts a registration ceremony and
/// must not be reachable with a hijacked session token alone.
async fn start_passkey_registration(State(state): State<AppState>, user: AuthUser, Json(body): Json<CurrentPasswordRequest>) -> Result<Json<PasskeyRegistrationStartResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (max_attempts, window) = crate::routes::auth::throttle_limits_for_organization(&state, user.organization_id).await;
    let throttle_key = manage_throttle_key(user.id);
    if !state.login_throttle.reserve(&throttle_key, max_attempts, window) {
        return Err(throttled_response());
    }
    match state.start_passkey_registration.execute(user.id, &user.username, Some(&body.current_password)).await {
        Ok((challenge_id, public_key)) => {
            state.login_throttle.clear(&throttle_key);
            Ok(Json(PasskeyRegistrationStartResponse { challenge_id, public_key: public_key.public_key }))
        }
        Err(e) => {
            if !matches!(e, ApplicationError::InvalidCredentials) {
                state.login_throttle.release(&throttle_key);
            }
            Err(application_error_response("failed to start passkey registration", e))
        }
    }
}

#[derive(Deserialize)]
struct PasskeyRegistrationFinishRequest {
    challenge_id: uuid::Uuid,
    credential: webauthn_rs::prelude::RegisterPublicKeyCredential,
    name: String,
}

/// 201 with the new passkey, as the list shows it.
async fn finish_passkey_registration(
    State(state): State<AppState>,
    user: AuthUser,
    Json(body): Json<PasskeyRegistrationFinishRequest>,
) -> Result<(StatusCode, Json<PasskeySummaryResponse>), (StatusCode, Json<ErrorResponse>)> {
    let id = state
        .finish_passkey_registration
        .execute(user.id, user.organization_id, body.challenge_id, &body.credential, &body.name)
        .await
        .map_err(|e| application_error_response("failed to finish passkey registration", e))?;
    let created = state
        .list_passkeys
        .execute(user.id)
        .await
        .map_err(|e| application_error_response("failed to list passkeys", e))?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| application_error_response("the new passkey is missing", artiferris_domain::error::DomainError::Infrastructure("passkey not found after registration".to_string()).into()))?;
    Ok((StatusCode::CREATED, Json(PasskeySummaryResponse::from(created))))
}

async fn delete_passkey(
    State(state): State<AppState>,
    user: AuthUser,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
    Json(body): Json<CurrentPasswordRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let (max_attempts, window) = crate::routes::auth::throttle_limits_for_organization(&state, user.organization_id).await;
    let throttle_key = manage_throttle_key(user.id);
    if !state.login_throttle.reserve(&throttle_key, max_attempts, window) {
        return Err(throttled_response());
    }
    let audit = SecurityAuditRecord { event: SecurityEvent::PasskeyDeleted { user_id: user.id, organization_id: user.organization_id, passkey_id: id }, actor_id: Some(user.id) };
    match state.delete_passkey.execute(user.id, id, &body.current_password, Some(&audit)).await {
        Ok(()) => {
            state.login_throttle.clear(&throttle_key);
            revoke_sessions(&state, &user).await?;
            Ok(StatusCode::NO_CONTENT)
        }
        Err(e) => {
            if !matches!(e, ApplicationError::InvalidCredentials) {
                state.login_throttle.release(&throttle_key);
            }
            Err(application_error_response("failed to delete passkey", e))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::Config;
    use crate::{build_router, state::AppState};
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use artiferris_application::use_cases::mfa::generate_current_totp_code;
    use tower::ServiceExt;
    use uuid::Uuid;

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

    /// An IP-literal `ARTIFERRIS_BASE_DOMAIN` is not a valid WebAuthn relying-party id: the webauthn client, built from
    /// `artiferris_base_domain` and not `public_url`, fails to construct.
    fn ip_literal_base_domain_config() -> Config {
        Config { artiferris_base_domain: "0.0.0.0".to_string(), ..test_config() }
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn passkey_registration_returns_503_when_base_domain_is_not_a_valid_domain(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &ip_literal_base_domain_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/passkey/register/start")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn mfa_status_starts_disabled(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app.oneshot(Request::builder().uri("/api/me/mfa").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["totp_enabled"], false);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn get_mfa_status_requires_authentication(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let app = build_router(state);

        let response = app.oneshot(Request::builder().uri("/api/me/mfa").body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn enrolling_returns_a_secret_and_an_otpauth_url(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/totp/enroll")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(!json["secret"].as_str().unwrap().is_empty());
        assert!(json["otpauth_url"].as_str().unwrap().starts_with("otpauth://totp/"));
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn enrolling_totp_with_the_wrong_password_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/totp/enroll")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"current_password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn confirming_with_a_valid_code_returns_ten_backup_codes_and_flips_status_to_enabled(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());

        let enroll_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/totp/enroll")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(enroll_response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let secret = json["secret"].as_str().unwrap();
        let code = generate_current_totp_code(secret);

        let confirm_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/totp/confirm")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(confirm_response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(confirm_response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["backup_codes"].as_array().unwrap().len(), 10);

        let status_response = app
            .oneshot(Request::builder().uri("/api/me/mfa").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = to_bytes(status_response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["totp_enabled"], true);
        assert_eq!(json["backup_codes_remaining"], 10);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn confirming_with_a_wrong_code_fails(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/totp/enroll")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/totp/confirm")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"code":"000000"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    async fn enroll_and_confirm(app: axum::Router, token: &str) {
        let enroll_response = Request::builder()
            .method("POST")
            .uri("/api/me/mfa/totp/enroll")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
            .unwrap();
        let response = app.clone().oneshot(enroll_response).await.unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let code = generate_current_totp_code(json["secret"].as_str().unwrap());

        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/me/mfa/totp/confirm")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn disabling_totp_requires_the_current_password(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());
        enroll_and_confirm(app.clone(), &token).await;

        let wrong_password_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/me/mfa/totp")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"current_password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_password_response.status(), axum::http::StatusCode::BAD_REQUEST);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/me/mfa/totp")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);

        assert_eq!(state.get_mfa_status.execute(state.users.find_by_username(&artiferris_domain::user::Username::parse("florian").unwrap()).await.unwrap().unwrap().id).await.unwrap().totp_enabled, false);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn hitting_the_failure_threshold_on_disable_totp_rejects_even_the_correct_password(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state.clone());
        enroll_and_confirm(app.clone(), &token).await;

        let disable_request = || {
            Request::builder()
                .method("DELETE")
                .uri("/api/me/mfa/totp")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(r#"{"current_password":"wrong"}"#))
                .unwrap()
        };
        for _ in 0..artiferris_application::login_throttle::MAX_LOGIN_ATTEMPTS {
            let response = app.clone().oneshot(disable_request()).await.unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        }

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/me/mfa/totp")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS, "an attacker with a stolen session must not be able to brute-force the real password without limit");

        let login_response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"username":"florian","password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            login_response.status(),
            axum::http::StatusCode::OK,
            "hitting the disable-TOTP throttle must not lock the real user out of login — they share no throttle key"
        );
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn regenerating_backup_codes_returns_a_fresh_set(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);
        enroll_and_confirm(app.clone(), &token).await;

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/backup-codes/regenerate")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["backup_codes"].as_array().unwrap().len(), 10);
    }

    /// Past `iat`'s whole-second precision, or the ordering against a revocation is ambiguous.
    async fn let_the_clock_tick() {
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    }

    async fn me_status(app: &axum::Router, token: &str) -> axum::http::StatusCode {
        app.clone().oneshot(Request::builder().uri("/api/me").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap().status()
    }

    fn password_request(method: &str, uri: &str, token: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
            .unwrap()
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn disabling_totp_ends_every_session(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);
        enroll_and_confirm(app.clone(), &token).await;
        assert_eq!(me_status(&app, &token).await, axum::http::StatusCode::OK);
        let_the_clock_tick().await;

        let response = app.clone().oneshot(password_request("DELETE", "/api/me/mfa/totp", &token)).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
        assert_eq!(me_status(&app, &token).await, axum::http::StatusCode::UNAUTHORIZED, "a session predating the removal must stop working, like after a password change");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn regenerating_backup_codes_ends_every_session(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);
        enroll_and_confirm(app.clone(), &token).await;
        let_the_clock_tick().await;

        let response = app.clone().oneshot(password_request("POST", "/api/me/mfa/backup-codes/regenerate", &token)).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(me_status(&app, &token).await, axum::http::StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn deleting_a_passkey_ends_every_session(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let user_id = state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let passkey_id = Uuid::new_v4();
        state
            .webauthn_credentials
            .insert(&artiferris_domain::webauthn::WebauthnCredential { id: passkey_id, user_id, name: "MacBook".to_string(), passkey_data: b"opaque".to_vec(), created_at: time::OffsetDateTime::now_utc(), last_used_at: None }, None)
            .await
            .unwrap();
        let app = build_router(state.clone());
        let_the_clock_tick().await;

        let response = app.clone().oneshot(password_request("DELETE", &format!("/api/me/mfa/passkey/{passkey_id}"), &token)).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
        assert_eq!(state.webauthn_credentials.count_for_user(user_id).await.unwrap(), 0);
        assert_eq!(me_status(&app, &token).await, axum::http::StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_wrong_password_on_disable_totp_keeps_the_session(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);
        enroll_and_confirm(app.clone(), &token).await;
        let_the_clock_tick().await;

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/me/mfa/totp")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"current_password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(me_status(&app, &token).await, axum::http::StatusCode::OK);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn passkey_list_starts_empty(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app.oneshot(Request::builder().uri("/api/me/mfa/passkey").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json.as_array().unwrap().len(), 0);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn list_passkeys_requires_authentication(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let app = build_router(state);

        let response = app.oneshot(Request::builder().uri("/api/me/mfa/passkey").body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn starting_passkey_registration_returns_a_challenge(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/passkey/register/start")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"current_password":"sup3r-s3cret!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["challenge_id"].is_string());
        assert_eq!(json["public_key"]["user"]["name"], "florian");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn starting_passkey_registration_with_the_wrong_password_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/passkey/register/start")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"current_password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn finishing_passkey_registration_with_an_unknown_challenge_fails(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/passkey/register/finish")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(format!(
                        r#"{{"challenge_id":"{}","name":"My key","credential":{{"id":"AAAA","rawId":"AAAA","response":{{"attestationObject":"","clientDataJSON":""}},"type":"public-key"}}}}"#,
                        uuid::Uuid::new_v4()
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn deleting_a_passkey_requires_the_current_password(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/me/mfa/passkey/{}", uuid::Uuid::new_v4()))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(r#"{"current_password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_burst_of_parallel_wrong_passwords_on_a_management_route_lets_only_the_limit_through(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        state.create_user.execute(Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.authenticate_user.execute("florian", "sup3r-s3cret!").await.unwrap();
        let app = build_router(state);

        let handles: Vec<_> = (0..40)
            .map(|_| {
                let app = app.clone();
                let request = Request::builder()
                    .method("POST")
                    .uri("/api/me/mfa/totp/enroll")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"current_password":"wrong"}"#))
                    .unwrap();
                tokio::spawn(async move { app.oneshot(request).await.unwrap().status() })
            })
            .collect();
        let statuses: Vec<_> = futures::future::join_all(handles).await.into_iter().map(|r| r.unwrap()).collect();

        let reached_the_check = statuses
            .iter()
            .filter(|s| **s == axum::http::StatusCode::BAD_REQUEST || **s == axum::http::StatusCode::SERVICE_UNAVAILABLE)
            .count();
        assert_eq!(reached_the_check, artiferris_application::login_throttle::MAX_LOGIN_ATTEMPTS, "{statuses:?}");
    }
}
