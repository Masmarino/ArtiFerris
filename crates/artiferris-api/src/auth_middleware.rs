use axum::extract::{FromRequestParts, MatchedPath, OptionalFromRequestParts, RawPathParams};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, RequestPartsExt};
use axum_extra::headers::authorization::Bearer;
use axum_extra::headers::Authorization;
use axum_extra::headers::HeaderMapExt;
use time::OffsetDateTime;
use artiferris_application::use_cases::api_token::{authenticate_api_token, API_TOKEN_PREFIX};
use artiferris_domain::token_scope::TokenGrant;
use artiferris_domain::user::{TokenIssuerPort, User};
use uuid::Uuid;

use crate::dto::ErrorResponse;
use crate::route_access::{self, Reach, RouteAccess, TokenRefusal};
use crate::state::AppState;

/// Re-read from the database on every request, so a deleted user's token stops working.
#[derive(Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub username: String,
    pub is_super_admin: bool,
    pub is_organization_admin: bool,
    pub organization_id: Uuid,
    pub created_at: OffsetDateTime,
    /// What the API token may do, `None` for a session. The extractor has already checked it against the route; the
    /// owner's rights above still decide the rest.
    pub grant: Option<TokenGrant>,
}

impl AuthUser {
    fn new(user: User, grant: Option<TokenGrant>) -> Self {
        AuthUser {
            id: user.id,
            username: user.username.as_str().to_string(),
            is_super_admin: user.is_super_admin,
            is_organization_admin: user.is_organization_admin,
            organization_id: user.organization_id,
            created_at: user.created_at,
            grant,
        }
    }

    /// The repositories an API token is limited to, `None` for a session or an unlimited token.
    pub fn limited_to(&self) -> Option<&[Uuid]> {
        self.grant.as_ref().and_then(TokenGrant::repositories)
    }

    pub fn reaches(&self, repository_id: Uuid) -> bool {
        self.limited_to().is_none_or(|ids| ids.contains(&repository_id))
    }

    /// For the part of an otherwise scoped route that only a signed-in person may use.
    pub fn require_session(&self) -> Result<(), TokenRefusal> {
        if self.grant.is_some() { Err(TokenRefusal::NeedsSession) } else { Ok(()) }
    }
}

#[derive(Debug)]
pub enum AuthRejection {
    Status(StatusCode),
    /// A valid API token that does not open this route.
    Token(TokenRefusal),
    /// A repository outside the token's limit, answered like a missing one.
    OutOfReach,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Status(status) => status.into_response(),
            Self::Token(refusal) => refusal.into_response(),
            Self::OutOfReach => (StatusCode::NOT_FOUND, Json(ErrorResponse::message("repository not found".to_string()))).into_response(),
        }
    }
}

fn bearer(parts: &Parts) -> Option<Authorization<Bearer>> {
    parts.headers.typed_get()
}

async fn authenticate_session(state: &AppState, jwt: &str) -> Result<AuthUser, AuthRejection> {
    let verified = state.token_issuer.verify(jwt).map_err(|_| AuthRejection::Status(StatusCode::UNAUTHORIZED))?;
    let user: User = state
        .users
        .find_by_id(verified.user_id)
        .await
        .map_err(|_| AuthRejection::Status(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(AuthRejection::Status(StatusCode::UNAUTHORIZED))?;
    if user.has_revoked_tokens_issued_at(verified.issued_at) {
        return Err(AuthRejection::Status(StatusCode::UNAUTHORIZED));
    }
    Ok(AuthUser::new(user, None))
}

/// Handlers then apply the owner's rights as they do for a session, so a token reaches the intersection of the two.
async fn authenticate_token(parts: &mut Parts, state: &AppState, plaintext: &str) -> Result<AuthUser, AuthRejection> {
    let (token, user) = authenticate_api_token(state.api_tokens.as_ref(), state.users.as_ref(), plaintext)
        .await
        .map_err(|_| AuthRejection::Status(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(AuthRejection::Status(StatusCode::UNAUTHORIZED))?;
    // Without a matched route nothing says what it needs.
    let access = parts.extensions.get::<MatchedPath>().map_or(RouteAccess::SessionOnly, |matched| route_access::route_access(&parts.method, matched.as_str()));
    route_access::check(&token.grant, access).map_err(AuthRejection::Token)?;
    if token.grant.repositories().is_some() && matches!(access, RouteAccess::Scoped(_, Reach::Repository)) {
        let params = parts.extract::<RawPathParams>().await.map_err(|_| AuthRejection::OutOfReach)?;
        let named = params.iter().find(|(name, _)| *name == "id").and_then(|(_, value)| Uuid::parse_str(value).ok());
        if !named.is_some_and(|id| token.grant.reaches(id)) {
            return Err(AuthRejection::OutOfReach);
        }
    }
    Ok(AuthUser::new(user, Some(token.grant)))
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Some(Authorization(bearer)) = bearer(parts) else { return Err(AuthRejection::Status(StatusCode::UNAUTHORIZED)) };
        if bearer.token().starts_with(API_TOKEN_PREFIX) {
            return authenticate_token(parts, state, bearer.token()).await;
        }
        authenticate_session(state, bearer.token()).await
    }
}

/// axum 0.8 no longer falls back to a blanket impl for `Option<T>` extractors, so this opts in: any rejection (no
/// header, malformed, expired or invalid session) becomes `None`, and a read-only handler taking `Option<AuthUser>`
/// treats them all like an anonymous caller.
///
/// An API token is the exception: whatever is wrong with it is said. Read as anonymous, a token without the scope would
/// find private repositories missing, and one limited to other repositories would still be shown the public ones.
impl OptionalFromRequestParts<AppState> for AuthUser {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Option<Self>, Self::Rejection> {
        let is_api_token = bearer(parts).is_some_and(|Authorization(bearer)| bearer.token().starts_with(API_TOKEN_PREFIX));
        match <Self as FromRequestParts<AppState>>::from_request_parts(parts, state).await {
            Ok(user) => Ok(Some(user)),
            Err(rejection) if is_api_token => Err(rejection),
            Err(_) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::state::AppState;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use axum::routing::get;
    use axum::Router;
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

    const PUBLIC_ORG: &str = "00000000-0000-0000-0000-000000000001";

    fn router(state: AppState) -> Router {
        async fn handler(user: AuthUser) -> String {
            user.username
        }
        Router::new().route("/", get(handler)).with_state(state)
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_valid_token_for_an_existing_user_succeeds(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let user_id = state.create_user.execute(Uuid::parse_str(PUBLIC_ORG).unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.token_issuer.issue(user_id, time::Duration::hours(12)).unwrap();
        let app = router(state);

        let response = app.oneshot(Request::builder().uri("/").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body, "florian".as_bytes());
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_missing_authorization_header_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let app = router(state);

        let response = app.oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_malformed_authorization_header_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let app = router(state);

        let response = app.oneshot(Request::builder().uri("/").header("authorization", "Bearer not-a-jwt").body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_non_bearer_authorization_scheme_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let app = router(state);

        let response = app.oneshot(Request::builder().uri("/").header("authorization", "Basic dXNlcjpwYXNz").body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn an_expired_token_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let user_id = state.create_user.execute(Uuid::parse_str(PUBLIC_ORG).unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        // Well past the ~60s clock-skew leeway jsonwebtoken allows.
        let token = state.token_issuer.issue(user_id, time::Duration::seconds(-300)).unwrap();
        let app = router(state);

        let response = app.oneshot(Request::builder().uri("/").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_token_for_a_deleted_user_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let user_id = state.create_user.execute(Uuid::parse_str(PUBLIC_ORG).unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.token_issuer.issue(user_id, time::Duration::hours(12)).unwrap();
        state.delete_user.execute(user_id, None).await.unwrap();
        let app = router(state);

        let response = app.oneshot(Request::builder().uri("/").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "a still-validly-signed token for a deleted user must not authenticate");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_token_issued_before_a_password_change_is_rejected(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let user_id = state.create_user.execute(Uuid::parse_str(PUBLIC_ORG).unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let token = state.token_issuer.issue(user_id, time::Duration::hours(12)).unwrap();

        // Force a real gap past iat's whole-second precision, or the ordering is ambiguous.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        state.users.update_password(user_id, "new-hash".to_string(), None).await.unwrap();
        let app = router(state);

        let response = app.oneshot(Request::builder().uri("/").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "a token issued before a password change must be rejected");
    }

    #[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
    async fn a_token_issued_after_a_password_change_still_works(pool: sqlx::PgPool) {
        let state = AppState::build(pool, &test_config());
        let user_id = state.create_user.execute(Uuid::parse_str(PUBLIC_ORG).unwrap(), "florian", "sup3r-s3cret!", false).await.unwrap();

        state.users.update_password(user_id, "new-hash".to_string(), None).await.unwrap();
        let token = state.token_issuer.issue(user_id, time::Duration::hours(12)).unwrap();
        let app = router(state);

        let response = app.oneshot(Request::builder().uri("/").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK, "a token issued after a password change must remain valid");
    }
}
