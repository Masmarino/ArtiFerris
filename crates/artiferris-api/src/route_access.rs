//! What an API token needs for each REST route. A session is never limited by this table.
//!
//! Every route is listed, by its template, so a repository called `scan` cannot change which rule applies. A route that
//! is missing here is refused to tokens, and `every_route_declares_its_access` fails until it is added.

use std::collections::HashMap;
use std::sync::LazyLock;

use artiferris_domain::token_scope::{ScopeArea, ScopeLevel, TokenGrant, TokenScope};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::dto::ErrorResponse;

/// How a token limited to some repositories fares on a route it has the scope for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// The route names one repository, as `{id}`: a repository outside the limit is a 404, like a missing one.
    Repository,
    /// The handler leaves out what the token does not reach.
    Narrowed,
    /// The route is about more than the listed repositories: refused to a limited token.
    Instance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAccess {
    /// Answers without looking at who calls.
    Public,
    /// Says who the token belongs to, nothing more.
    AnyToken,
    /// Only a signed-in person: their own credentials and tokens, and whatever hands out someone's credentials or
    /// administrator rights. A token doing that could outlive its own revocation.
    SessionOnly,
    Scoped(TokenScope, Reach),
}

/// Why a valid token is refused. The codes are part of the API.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenRefusal {
    /// A token from before scopes, which opens npm and Docker only.
    Legacy,
    MissingScope(TokenScope),
    NeedsSession,
    LimitedToRepositories,
}

impl TokenRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Legacy | Self::MissingScope(_) => "insufficient_scope",
            Self::NeedsSession => "session_required",
            Self::LimitedToRepositories => "token_limited_to_repositories",
        }
    }


    /// The refusal as the handlers answer their own errors.
    pub fn into_error(self) -> (StatusCode, Json<ErrorResponse>) {
        let message = match &self {
            Self::Legacy => "this token predates scopes and only opens npm and Docker: create a new one for the REST API".to_string(),
            Self::MissingScope(scope) => format!("this token lacks the scope {scope}"),
            Self::NeedsSession => "this action needs a signed-in session, an API token cannot do it".to_string(),
            Self::LimitedToRepositories => "this token is limited to some repositories and this route is about more than them".to_string(),
        };
        (StatusCode::FORBIDDEN, Json(ErrorResponse { error: message, code: Some(self.code()) }))
    }
}

impl IntoResponse for TokenRefusal {
    fn into_response(self) -> Response {
        self.into_error().into_response()
    }
}

/// Whether `grant` opens the route, short of the repository it names.
pub fn check(grant: &TokenGrant, access: RouteAccess) -> Result<(), TokenRefusal> {
    if *grant == TokenGrant::Legacy {
        return Err(TokenRefusal::Legacy);
    }
    match access {
        RouteAccess::AnyToken => Ok(()),
        // A public route has no caller to authenticate: reaching this point means the table is wrong about it.
        RouteAccess::Public | RouteAccess::SessionOnly => Err(TokenRefusal::NeedsSession),
        RouteAccess::Scoped(scope, _) if !grant.allows(scope) => Err(TokenRefusal::MissingScope(scope)),
        RouteAccess::Scoped(_, Reach::Instance) if grant.repositories().is_some() => Err(TokenRefusal::LimitedToRepositories),
        RouteAccess::Scoped(..) => Ok(()),
    }
}

pub fn route_access(method: &Method, template: &str) -> RouteAccess {
    // axum answers HEAD with the GET handler.
    let method = if method == Method::HEAD { "GET" } else { method.as_str() };
    BY_ROUTE.get(&(method, template)).copied().unwrap_or(RouteAccess::SessionOnly)
}

static BY_ROUTE: LazyLock<HashMap<(&'static str, &'static str), RouteAccess>> =
    LazyLock::new(|| ROUTES.iter().map(|(method, template, access)| ((*method, *template), *access)).collect());

const fn read(area: ScopeArea, reach: Reach) -> RouteAccess {
    RouteAccess::Scoped(TokenScope::new(area, ScopeLevel::Read), reach)
}

const fn write(area: ScopeArea, reach: Reach) -> RouteAccess {
    RouteAccess::Scoped(TokenScope::new(area, ScopeLevel::Write), reach)
}

use Reach::{Instance, Narrowed, Repository};
use RouteAccess::{AnyToken, Public, SessionOnly};
use ScopeArea::{Admin, Organizations, Packages, Repositories, Scans};

const ROUTES: &[(&str, &str, RouteAccess)] = &[
    ("GET", "/api/version", Public),
    ("GET", "/api/audit/events", read(Admin, Instance)),
    ("GET", "/api/admin/metrics", read(Admin, Instance)),
    ("GET", "/api/admin/metrics/history", read(Admin, Instance)),
    ("GET", "/api/admin/health", read(Admin, Instance)),
    ("GET", "/api/admin/stats", read(Admin, Instance)),
    ("GET", "/api/admin/security/blocked", read(Admin, Instance)),
    ("DELETE", "/api/admin/login-throttle/{username}", write(Admin, Instance)),
    ("GET", "/api/admin/tokens", SessionOnly),
    ("DELETE", "/api/admin/tokens/{id}", SessionOnly),
    ("GET", "/api/admin/settings", read(Admin, Instance)),
    ("PUT", "/api/admin/settings", write(Admin, Instance)),
    ("GET", "/api/admin/settings/smtp", read(Admin, Instance)),
    ("PUT", "/api/admin/settings/smtp", SessionOnly),
    ("POST", "/api/admin/settings/smtp/test", write(Admin, Instance)),
    ("GET", "/api/admin/export/configuration", read(Admin, Instance)),
    ("POST", "/api/admin/import/configuration", SessionOnly),
    ("GET", "/api/tokens", SessionOnly),
    ("POST", "/api/tokens", SessionOnly),
    ("DELETE", "/api/tokens/{id}", SessionOnly),
    ("POST", "/api/auth/login", Public),
    ("POST", "/api/auth/register", Public),
    ("POST", "/api/auth/sso/ldap", Public),
    ("GET", "/api/auth/sso/config", Public),
    ("GET", "/api/auth/sso/oidc/login", Public),
    ("GET", "/api/auth/sso/oidc/callback", Public),
    ("POST", "/api/auth/logout", Public),
    ("POST", "/api/auth/activate", Public),
    ("POST", "/api/auth/reset-password", Public),
    ("POST", "/api/auth/mfa/verify", Public),
    ("POST", "/api/auth/mfa/passkey/start", Public),
    ("POST", "/api/auth/mfa/passkey/finish", Public),
    ("POST", "/api/auth/mfa/setup/totp/enroll", Public),
    ("POST", "/api/auth/mfa/setup/totp/confirm", Public),
    ("POST", "/api/auth/mfa/setup/passkey/start", Public),
    ("POST", "/api/auth/mfa/setup/passkey/finish", Public),
    ("POST", "/api/auth/logout-all", SessionOnly),
    ("GET", "/api/me", AnyToken),
    ("PUT", "/api/me/language", SessionOnly),
    ("PUT", "/api/me/password", SessionOnly),
    ("GET", "/api/branding/logo", Public),
    ("GET", "/api/branding/favicon", Public),
    ("GET", "/api/admin/branding/logo", read(Admin, Instance)),
    ("PUT", "/api/admin/branding/logo", write(Admin, Instance)),
    ("DELETE", "/api/admin/branding/logo", write(Admin, Instance)),
    ("GET", "/api/admin/branding/favicon", read(Admin, Instance)),
    ("PUT", "/api/admin/branding/favicon", write(Admin, Instance)),
    ("DELETE", "/api/admin/branding/favicon", write(Admin, Instance)),
    ("GET", "/api/me/mfa", SessionOnly),
    ("POST", "/api/me/mfa/totp/enroll", SessionOnly),
    ("POST", "/api/me/mfa/totp/confirm", SessionOnly),
    ("DELETE", "/api/me/mfa/totp", SessionOnly),
    ("POST", "/api/me/mfa/backup-codes/regenerate", SessionOnly),
    ("GET", "/api/me/mfa/passkey", SessionOnly),
    ("POST", "/api/me/mfa/passkey/register/start", SessionOnly),
    ("POST", "/api/me/mfa/passkey/register/finish", SessionOnly),
    ("DELETE", "/api/me/mfa/passkey/{id}", SessionOnly),
    ("POST", "/api/organizations", write(Organizations, Instance)),
    ("GET", "/api/organizations", read(Organizations, Instance)),
    ("GET", "/api/organizations/{id}", read(Organizations, Instance)),
    ("GET", "/api/organizations/{id}/users", read(Organizations, Instance)),
    ("POST", "/api/organizations/{id}/users", write(Organizations, Instance)),
    ("PUT", "/api/organizations/{id}/users/{user_id}/organization-admin", SessionOnly),
    ("GET", "/api/organizations/{id}/identity-provider", read(Organizations, Instance)),
    ("PUT", "/api/organizations/{id}/identity-provider", SessionOnly),
    ("DELETE", "/api/organizations/{id}/identity-provider", SessionOnly),
    ("GET", "/api/public/catalogs", Public),
    ("GET", "/api/public/search", Public),
    ("GET", "/api/search", read(Packages, Narrowed)),
    ("GET", "/api/public/suggest", Public),
    ("GET", "/api/public/owners/{kind}/{slug}", Public),
    ("GET", "/api/me/repository", read(Repositories, Instance)),
    ("POST", "/api/me/repository", write(Repositories, Instance)),
    ("GET", "/api/me/repository/projects", read(Repositories, Narrowed)),
    ("POST", "/api/me/repository/projects", write(Repositories, Instance)),
    ("GET", "/api/repositories", read(Repositories, Narrowed)),
    ("POST", "/api/repositories", write(Repositories, Instance)),
    ("GET", "/api/repositories/{id}", read(Repositories, Repository)),
    ("PATCH", "/api/repositories/{id}", write(Repositories, Repository)),
    ("DELETE", "/api/repositories/{id}", write(Repositories, Repository)),
    ("GET", "/api/repositories/by-owner/{username}/{repo_name}", read(Repositories, Narrowed)),
    ("GET", "/api/repositories/by-org/{slug}/{repo_name}", read(Repositories, Narrowed)),
    ("POST", "/api/repositories/{id}/group-members", write(Repositories, Repository)),
    ("DELETE", "/api/repositories/{id}/group-members/{member_id}", write(Repositories, Repository)),
    ("PUT", "/api/repositories/{id}/quota", write(Repositories, Repository)),
    ("PUT", "/api/repositories/{id}/retention", write(Repositories, Repository)),
    ("PUT", "/api/repositories/{id}/visibility", write(Repositories, Repository)),
    ("GET", "/api/repositories/{id}/permissions", read(Repositories, Repository)),
    ("PUT", "/api/repositories/{id}/permissions/{user_id}", write(Repositories, Repository)),
    ("DELETE", "/api/repositories/{id}/permissions/{user_id}", write(Repositories, Repository)),
    ("GET", "/api/repositories/{id}/packages", read(Packages, Repository)),
    ("GET", "/api/repositories/{id}/packages/npm/{name}", read(Packages, Repository)),
    ("DELETE", "/api/repositories/{id}/packages/npm/{name}", write(Packages, Repository)),
    ("DELETE", "/api/repositories/{id}/packages/npm/{name}/versions/{version}", write(Packages, Repository)),
    ("GET", "/api/repositories/{id}/packages/npm/{name}/audit", read(Scans, Repository)),
    ("GET", "/api/repositories/{id}/packages/npm/{name}/versions/{version}/dependency-audit", read(Scans, Repository)),
    ("POST", "/api/repositories/{id}/packages/npm/{name}/versions/{version}/dependency-audit", write(Scans, Repository)),
    ("GET", "/api/repositories/{id}/packages/docker/{image}", read(Packages, Repository)),
    ("DELETE", "/api/repositories/{id}/packages/docker/{image}", write(Packages, Repository)),
    ("DELETE", "/api/repositories/{id}/packages/docker/{image}/tags/{tag}", write(Packages, Repository)),
    ("GET", "/api/repositories/{id}/packages/docker/{image}/tags/{tag}/scan", read(Scans, Repository)),
    ("POST", "/api/repositories/{id}/packages/docker/{image}/tags/{tag}/scan", write(Scans, Repository)),
    ("GET", "/api/users", read(Organizations, Instance)),
    ("POST", "/api/users", write(Organizations, Instance)),
    ("GET", "/api/users/{id}", read(Organizations, Instance)),
    ("DELETE", "/api/users/{id}", write(Organizations, Instance)),
    ("PUT", "/api/users/{id}/super-admin", SessionOnly),
    ("POST", "/api/users/{id}/resend-invitation", SessionOnly),
    ("DELETE", "/api/users/{id}/mfa", SessionOnly),
    ("POST", "/api/users/{id}/reset-password", SessionOnly),
    ("GET", "/api/users/lookup", read(Organizations, Instance)),
    ("GET", "/api/users/search", read(Organizations, Instance)),
    ("GET", "/api/users/{id}/permissions", read(Organizations, Instance)),
];

#[cfg(test)]
#[path = "route_access_tests.rs"]
mod tests;
