use std::collections::BTreeSet;
use std::path::Path;

use artiferris_domain::package_repository::{RepositoryFormat, RepositoryType};
use artiferris_domain::permission::Role;
use axum::body::{to_bytes, Body};
use axum::http::Request;
use axum::Router;
use base64::Engine;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use super::*;
use crate::build_router;
use crate::config::Config;
use crate::state::AppState;

const PASSWORD: &str = "sup3r-s3cret!";
const REFUSALS: [&str; 3] = ["insufficient_scope", "session_required", "token_limited_to_repositories"];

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

fn public_org() -> Uuid {
    Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap()
}

fn scoped(scopes: &[&str], repositories: Option<Vec<Uuid>>) -> TokenGrant {
    TokenGrant::Scoped { scopes: scopes.iter().map(|scope| scope.parse().unwrap()).collect(), repositories }
}

fn all_scopes_but(refused: Option<TokenScope>) -> Vec<TokenScope> {
    ScopeArea::ALL
        .into_iter()
        .flat_map(|area| [TokenScope::new(area, ScopeLevel::Read), TokenScope::new(area, ScopeLevel::Write)])
        .filter(|scope| refused.is_none_or(|refused| !scope.covers(refused)))
        .collect()
}

async fn user(state: &AppState, username: &str, super_admin: bool) -> (Uuid, String) {
    let id = state.create_user.execute(public_org(), username, PASSWORD, super_admin).await.unwrap();
    (id, state.authenticate_user.execute(username, PASSWORD).await.unwrap())
}

async fn token(state: &AppState, owner: Uuid, grant: TokenGrant) -> String {
    state.create_api_token.execute(owner, "test", grant).await.unwrap().1
}

async fn repository(state: &AppState, name: &str, format: RepositoryFormat, owner: Uuid) -> Uuid {
    state.create_repository.execute(public_org(), name, format, RepositoryType::Hosted, None, None, None, owner).await.unwrap()
}

async fn send_as(app: &Router, method: &str, uri: &str, authorization: Option<String>, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri).header("host", "artiferris.localhost");
    if let Some(authorization) = authorization {
        request = request.header("authorization", authorization);
    }
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let response = app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn send(app: &Router, method: &str, uri: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    send_as(app, method, uri, Some(format!("Bearer {token}")), body).await
}

fn names(list: &Value) -> Vec<&str> {
    list.as_array().unwrap().iter().map(|each| each["name"].as_str().unwrap()).collect()
}

fn source_files(directory: &Path, files: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            source_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") && !path.to_string_lossy().contains("test") {
            files.push(path);
        }
    }
}

/// Every `(method, template)` given to `.route(...)` in this crate, read from its source: axum does not list its routes.
fn declared_routes() -> BTreeSet<(String, String)> {
    let mut files = Vec::new();
    source_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    let mut routes = BTreeSet::new();
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        let production = source.split("#[cfg(test)]\nmod tests").next().unwrap();
        for call in production.split(".route(").skip(1) {
            let mut depth = 1;
            let end = call
                .find(|c| {
                    depth += match c {
                        '(' => 1,
                        ')' => -1,
                        _ => 0,
                    };
                    depth == 0
                })
                .unwrap();
            let (template, handlers) = call[..end].trim_start().strip_prefix('"').unwrap_or_else(|| panic!("a route whose template is not a literal in {file:?}")).split_once('"').unwrap();
            if !template.starts_with("/api/") {
                continue;
            }
            let before = routes.len();
            for method in ["get", "post", "put", "patch", "delete", "head", "options", "any", "on"] {
                let named = handlers.match_indices(&format!("{method}(")).any(|(at, _)| !handlers[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_'));
                if named {
                    routes.insert((method.to_uppercase(), template.to_string()));
                }
            }
            assert!(routes.len() > before, "no method found for {template} in {file:?}");
        }
    }
    routes
}

#[test]
fn every_route_declares_its_access() {
    let listed: BTreeSet<(String, String)> = ROUTES.iter().map(|(method, template, _)| (method.to_string(), template.to_string())).collect();
    let declared = declared_routes();

    assert!(declared.len() > 100, "the source scan found only {} routes", declared.len());
    assert_eq!(listed.len(), ROUTES.len(), "a route is listed twice");
    assert_eq!(declared.difference(&listed).collect::<Vec<_>>(), Vec::<&(String, String)>::new(), "add these to ROUTES in route_access.rs");
    assert_eq!(listed.difference(&declared).collect::<Vec<_>>(), Vec::<&(String, String)>::new(), "these no longer exist");
}

#[test]
fn a_route_nobody_listed_is_refused_to_tokens_and_head_follows_get() {
    assert_eq!(route_access(&Method::GET, "/api/something-new"), RouteAccess::SessionOnly);
    assert_eq!(route_access(&Method::HEAD, "/api/repositories"), route_access(&Method::GET, "/api/repositories"));
}

/// Sends a real request to every route, so a handler that forgot to ask who calls, or a wrong line in the table, shows.
#[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
async fn every_route_enforces_what_it_declares(pool: sqlx::PgPool) {
    let state = AppState::build(pool, &test_config());
    let (root, _) = user(&state, "root", true).await;
    let reachable = repository(&state, "reachable", RepositoryFormat::Npm, root).await;
    let everything = token(&state, root, TokenGrant::Scoped { scopes: all_scopes_but(None), repositories: None }).await;
    let limited = token(&state, root, TokenGrant::Scoped { scopes: all_scopes_but(None), repositories: Some(vec![reachable]) }).await;
    let legacy = token(&state, root, TokenGrant::Legacy).await;
    let mut without = HashMap::new();
    for scope in all_scopes_but(None) {
        without.insert(scope, token(&state, root, TokenGrant::Scoped { scopes: all_scopes_but(Some(scope)), repositories: None }).await);
    }
    let app = build_router(state);

    for (method, template, access) in ROUTES {
        let uri = template
            .split('/')
            .map(|segment| match segment {
                "{kind}" => "organization".to_string(),
                _ if segment.starts_with('{') && segment.ends_with("id}") => Uuid::new_v4().to_string(),
                _ => segment.replace(['{', '}'], ""),
            })
            .collect::<Vec<_>>()
            .join("/");
        let route = format!("{method} {template}");
        let code = |body: &Value| body["code"].as_str().unwrap_or_default().to_string();

        let (status, body) = send(&app, method, &uri, &everything, None).await;
        match access {
            RouteAccess::SessionOnly => assert_eq!((status, code(&body).as_str()), (StatusCode::FORBIDDEN, "session_required"), "{route}"),
            _ => assert!(status != StatusCode::UNAUTHORIZED && !REFUSALS.contains(&code(&body).as_str()) || *access == RouteAccess::Public && !REFUSALS.contains(&code(&body).as_str()), "{route}: {status} {body}"),
        }
        if *access == RouteAccess::Public {
            continue;
        }
        let (status, body) = send(&app, method, &uri, &legacy, None).await;
        assert_eq!((status, code(&body).as_str()), (StatusCode::FORBIDDEN, "insufficient_scope"), "{route} with a token from before scopes");
        let RouteAccess::Scoped(scope, reach) = access else { continue };
        let (status, body) = send(&app, method, &uri, &without[scope], None).await;
        assert_eq!((status, code(&body).as_str()), (StatusCode::FORBIDDEN, "insufficient_scope"), "{route} without {scope}");
        let (status, body) = send(&app, method, &uri, &limited, None).await;
        match reach {
            Reach::Instance => assert_eq!((status, code(&body).as_str()), (StatusCode::FORBIDDEN, "token_limited_to_repositories"), "{route}"),
            Reach::Repository => assert_eq!((status, body["error"].as_str()), (StatusCode::NOT_FOUND, Some("repository not found")), "{route}"),
            Reach::Narrowed => assert!(!REFUSALS.contains(&code(&body).as_str()), "{route}: {status} {body}"),
        }
    }
}

#[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
async fn a_token_reaches_the_intersection_of_its_scopes_and_its_owners_rights(pool: sqlx::PgPool) {
    let state = AppState::build(pool, &test_config());
    let (root, _) = user(&state, "root", true).await;
    let (member, _) = user(&state, "member", false).await;
    let libs = repository(&state, "libs", RepositoryFormat::Npm, root).await;
    let closed = repository(&state, "closed", RepositoryFormat::Npm, root).await;
    state.grant_permission.execute(member, libs, Role::Read, root).await.unwrap();
    let writer = token(&state, member, scoped(&["repositories:write", "packages:write", "organizations:write"], None)).await;
    let app = build_router(state);

    let (status, listed) = send(&app, "GET", "/api/repositories", &writer, None).await;
    assert_eq!((status, names(&listed)), (StatusCode::OK, vec!["libs"]));
    let (status, _) = send(&app, "DELETE", &format!("/api/repositories/{libs}"), &writer, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the scope does not add to a read-only grant");
    let (status, _) = send(&app, "GET", &format!("/api/repositories/{closed}"), &writer, None).await;
    assert!(status.is_client_error());
    let (status, _) = send(&app, "GET", "/api/users", &writer, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
async fn a_limited_token_does_not_see_the_other_repositories_even_public_ones(pool: sqlx::PgPool) {
    let state = AppState::build(pool, &test_config());
    let (root, session) = user(&state, "root", true).await;
    let mine = repository(&state, "mine", RepositoryFormat::Npm, root).await;
    let open = repository(&state, "open", RepositoryFormat::Npm, root).await;
    let group = state.create_repository.execute(public_org(), "group", RepositoryFormat::Npm, RepositoryType::Group, None, None, None, root).await.unwrap();
    let secret = repository(&state, "secret", RepositoryFormat::Npm, root).await;
    let limited = token(&state, root, scoped(&["repositories:write", "packages:read"], Some(vec![mine, group]))).await;
    let app = build_router(state);
    let (status, _) = send(&app, "PUT", &format!("/api/repositories/{open}/visibility"), &session, Some(json!({ "is_public": true }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (_, listed) = send(&app, "GET", "/api/repositories", &limited, None).await;
    assert_eq!(names(&listed).into_iter().collect::<BTreeSet<_>>(), BTreeSet::from(["group", "mine"]));
    assert_eq!(send(&app, "GET", &format!("/api/repositories/{mine}"), &limited, None).await.0, StatusCode::OK);
    for uri in [format!("/api/repositories/{open}"), format!("/api/repositories/{open}/packages"), format!("/api/repositories/{secret}"), "/api/repositories/by-org/public/open".to_string()] {
        assert_eq!(send(&app, "GET", &uri, &limited, None).await.0, StatusCode::NOT_FOUND, "{uri}");
    }
    let (status, _) = send(&app, "POST", &format!("/api/repositories/{group}/group-members"), &limited, Some(json!({ "member_repository_id": secret, "position": 0 }))).await;
    assert!(status.is_client_error(), "a group it manages must not pull in a repository it cannot see: {status}");
}

#[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
async fn a_token_cannot_make_an_administrator(pool: sqlx::PgPool) {
    let state = AppState::build(pool, &test_config());
    let (root, _) = user(&state, "root", true).await;
    let manager = token(&state, root, scoped(&["organizations:write"], None)).await;
    let app = build_router(state.clone());

    for (uri, body) in [
        ("/api/users".to_string(), json!({ "email": "a@example.com", "is_super_admin": true })),
        ("/api/users".to_string(), json!({ "email": "b@example.com", "is_super_admin": false, "is_organization_admin": true })),
        (format!("/api/organizations/{}/users", public_org()), json!({ "email": "c@example.com", "is_organization_admin": true })),
    ] {
        let (status, answer) = send(&app, "POST", &uri, &manager, Some(body)).await;
        assert_eq!((status, answer["code"].as_str()), (StatusCode::FORBIDDEN, Some("session_required")), "{uri}");
    }
    let (status, _) = send(&app, "POST", "/api/users", &manager, Some(json!({ "email": "d@example.com", "is_super_admin": false }))).await;
    assert_eq!(status, StatusCode::CREATED, "an ordinary member is what the scope is for");
}

#[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
async fn an_unusable_token_is_refused_where_an_anonymous_caller_is_not(pool: sqlx::PgPool) {
    let state = AppState::build(pool, &test_config());
    let (root, session) = user(&state, "root", true).await;
    let open = repository(&state, "open", RepositoryFormat::Npm, root).await;
    let (revoked_id, revoked) = state.create_api_token.execute(root, "old", scoped(&["repositories:read"], None)).await.unwrap();
    state.revoke_api_token.execute(revoked_id, root).await.unwrap();
    let app = build_router(state);
    send(&app, "PUT", &format!("/api/repositories/{open}/visibility"), &session, Some(json!({ "is_public": true }))).await;
    let uri = format!("/api/repositories/{open}");

    assert_eq!(send_as(&app, "GET", &uri, None, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, "GET", &uri, &revoked, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, "GET", &uri, "hgr_never-issued", None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, "GET", &uri, "not-a-session", None).await.0, StatusCode::OK, "a stale session still reads as anonymous");
}

#[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
async fn a_token_is_created_with_its_scopes_and_lists_them(pool: sqlx::PgPool) {
    let state = AppState::build(pool, &test_config());
    let (root, root_session) = user(&state, "root", true).await;
    let (member, session) = user(&state, "member", false).await;
    let libs = repository(&state, "libs", RepositoryFormat::Npm, root).await;
    let closed = repository(&state, "closed", RepositoryFormat::Npm, root).await;
    state.grant_permission.execute(member, libs, Role::Read, root).await.unwrap();
    token(&state, member, TokenGrant::Legacy).await;
    let app = build_router(state);

    let (status, _) = send(&app, "POST", "/api/tokens", &session, Some(json!({ "label": "default" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = send(&app, "POST", "/api/tokens", &session, Some(json!({ "label": "agent", "scopes": ["packages:read", "scans:read"], "repository_ids": [libs] }))).await;
    assert_eq!(status, StatusCode::CREATED);
    for refused in [
        json!({ "label": "x", "scopes": [] }),
        json!({ "label": "x", "scopes": ["packages:everything"] }),
        json!({ "label": "x", "scopes": ["admin:read"] }),
        json!({ "label": "x", "scopes": ["packages:read"], "repository_ids": [closed] }),
        json!({ "label": "x", "scopes": ["packages:read"], "repository_ids": [Uuid::new_v4()] }),
    ] {
        assert_eq!(send(&app, "POST", "/api/tokens", &session, Some(refused.clone())).await.0, StatusCode::BAD_REQUEST, "{refused}");
    }

    let (_, own) = send(&app, "GET", "/api/tokens", &session, None).await;
    let (_, admin) = send(&app, "GET", "/api/admin/tokens", &root_session, None).await;
    for listed in [&own, &admin] {
        let by_label = |label: &str| listed.as_array().unwrap().iter().find(|each| each["label"] == label).unwrap().clone();
        assert_eq!(listed.as_array().unwrap().len(), 3);
        assert_eq!(by_label("agent")["scopes"], json!(["packages:read", "scans:read"]));
        assert_eq!(by_label("agent")["repositories"], json!([{ "id": libs, "name": "libs" }]));
        assert_eq!(by_label("default")["scopes"], json!(["packages:write"]));
        assert_eq!((&by_label("test")["scopes"], &by_label("test")["repositories"]), (&Value::Null, &Value::Null));
    }
}

fn npm_document(name: &str) -> Value {
    json!({
        "name": name,
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": { "name": name, "version": "1.0.0", "dist": {} } },
        "_attachments": { format!("{name}-1.0.0.tgz"): { "data": base64::engine::general_purpose::STANDARD.encode(b"tarball") } }
    })
}

#[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
async fn npm_applies_the_level_and_the_limit(pool: sqlx::PgPool) {
    let state = AppState::build(pool, &test_config());
    let (root, _) = user(&state, "root", true).await;
    let mine = repository(&state, "mine", RepositoryFormat::Npm, root).await;
    let other = repository(&state, "other", RepositoryFormat::Npm, root).await;
    let group = state.create_repository.execute(public_org(), "group", RepositoryFormat::Npm, RepositoryType::Group, None, None, None, root).await.unwrap();
    state.add_group_member.execute(group, mine, 0, root).await.unwrap();
    state.add_group_member.execute(group, other, 1, root).await.unwrap();
    let grouped = token(&state, root, scoped(&["packages:read"], Some(vec![group, mine]))).await;
    let legacy = token(&state, root, TokenGrant::Legacy).await;
    let reader = token(&state, root, scoped(&["packages:read"], None)).await;
    let limited = token(&state, root, scoped(&["packages:write"], Some(vec![mine]))).await;
    let unrelated = token(&state, root, scoped(&["scans:write"], None)).await;
    let app = build_router(state);
    let publish = async |token: &str, repository: &str, name: &str| send(&app, "PUT", &format!("/npm/{repository}/{name}"), token, Some(npm_document(name))).await.0;
    let read = async |token: &str, repository: &str, name: &str| send(&app, "GET", &format!("/npm/{repository}/{name}"), token, None).await.0;

    assert!(publish(&legacy, "mine", "a").await.is_success(), "a token from before scopes still publishes");
    assert!(publish(&legacy, "other", "b").await.is_success());
    assert_eq!(read(&legacy, "other", "b").await, StatusCode::OK);

    assert_eq!(read(&reader, "mine", "a").await, StatusCode::OK);
    assert_eq!(publish(&reader, "mine", "c").await, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "DELETE", "/npm/mine/a/-rev/1", &reader, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "PUT", "/npm/mine/-/package/a/dist-tags/beta", &reader, Some(json!("1.0.0"))).await.0, StatusCode::FORBIDDEN);

    assert!(publish(&limited, "mine", "d").await.is_success());
    assert_eq!(publish(&limited, "other", "e").await, StatusCode::NOT_FOUND);
    assert_eq!(read(&limited, "other", "b").await, StatusCode::NOT_FOUND);

    assert_eq!(read(&unrelated, "mine", "a").await, StatusCode::FORBIDDEN);

    assert_eq!(read(&legacy, "group", "b").await, StatusCode::OK);
    assert_eq!(read(&grouped, "group", "a").await, StatusCode::OK);
    assert_eq!(read(&grouped, "group", "b").await, StatusCode::NOT_FOUND, "a group must not open a member outside the limit");
}

#[sqlx::test(migrations = "../artiferris-infrastructure/migrations")]
async fn docker_applies_the_level_and_the_limit(pool: sqlx::PgPool) {
    let state = AppState::build(pool, &test_config());
    let (root, _) = user(&state, "root", true).await;
    let mine = repository(&state, "mine", RepositoryFormat::Docker, root).await;
    repository(&state, "other", RepositoryFormat::Docker, root).await;
    let legacy = token(&state, root, TokenGrant::Legacy).await;
    let reader = token(&state, root, scoped(&["packages:read"], None)).await;
    let limited = token(&state, root, scoped(&["packages:write"], Some(vec![mine]))).await;
    let unrelated = token(&state, root, scoped(&["scans:write"], None)).await;
    let app = build_router(state);
    let bearer = async |token: &str, repository: &str| {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("any:{token}"));
        let (status, body) = send_as(&app, "GET", &format!("/v2/token?scope=repository:{repository}/app:pull,push"), Some(format!("Basic {basic}")), None).await;
        assert_eq!(status, StatusCode::OK);
        body["token"].as_str().unwrap().to_string()
    };
    let push = async |token: &str, repository: &str| {
        let bearer = bearer(token, repository).await;
        send(&app, "POST", &format!("/v2/{repository}/app/blobs/uploads/"), &bearer, None).await.0
    };
    // No image was pushed: a caller who may read gets the 404 of a missing tag, one who may not is refused first.
    let pull = async |token: &str, repository: &str| {
        let bearer = bearer(token, repository).await;
        send(&app, "GET", &format!("/v2/{repository}/app/manifests/latest"), &bearer, None).await.0
    };

    assert_eq!(push(&legacy, "other").await, StatusCode::ACCEPTED, "a token from before scopes still pushes");
    assert_eq!(push(&reader, "mine").await, StatusCode::FORBIDDEN);
    assert_eq!(pull(&reader, "mine").await, StatusCode::NOT_FOUND);
    assert_eq!(push(&limited, "mine").await, StatusCode::ACCEPTED);
    assert_eq!(push(&limited, "other").await, StatusCode::FORBIDDEN);
    assert_eq!(pull(&limited, "other").await, StatusCode::FORBIDDEN);
    assert_eq!(pull(&unrelated, "mine").await, StatusCode::FORBIDDEN);
    let unrelated_bearer = bearer(&unrelated, "mine").await;
    assert_eq!(send(&app, "GET", "/v2/_catalog", &unrelated_bearer, None).await.0, StatusCode::FORBIDDEN);
}
