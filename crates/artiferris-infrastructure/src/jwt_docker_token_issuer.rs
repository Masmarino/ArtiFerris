use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use artiferris_domain::docker_registry::{DOCKER_ACCESS_TOKEN_TTL_SECONDS, DockerAccessClaims, DockerGrantedScope, DockerTokenIssuerPort};
use artiferris_domain::error::DomainError;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error_ext::InfraErr;
use crate::token_keys::derive_signing_key;

#[derive(Debug, Serialize, Deserialize)]
struct ScopeClaim {
    resource_type: String,
    name: String,
    actions: Vec<String>,
    granted_repository_id: Option<Uuid>,
}

const DOCKER_ACCESS_TOKEN_TYPE: &str = "docker-access";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    sub: Uuid,
    /// Lets the data-plane extractor reject a token minted before the user's `tokens_valid_after`.
    iat: i64,
    exp: i64,
    scope: Option<ScopeClaim>,
    typ: String,
    org: Uuid,
    super_admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_token: Option<Uuid>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    scanner: bool,
}

/// Outlasts one image scan, whose layers are all pulled with the same token.
const SCANNER_TOKEN_TTL: Duration = Duration::minutes(6);

pub struct JwtDockerTokenIssuer {
    key: [u8; 32],
    ttl: Duration,
}

impl JwtDockerTokenIssuer {
    pub fn new(secret: String) -> Self {
        Self::with_ttl(secret, Duration::seconds(DOCKER_ACCESS_TOKEN_TTL_SECONDS))
    }

    pub fn with_ttl(secret: String, ttl: Duration) -> Self {
        Self { key: derive_signing_key(&secret, DOCKER_ACCESS_TOKEN_TYPE), ttl }
    }

    fn mint(&self, api_token_id: Option<Uuid>, user_id: Uuid, organization_id: Uuid, is_super_admin: bool, granted_scope: Option<DockerGrantedScope>) -> Result<String, DomainError> {
        let now = OffsetDateTime::now_utc();
        let claims = Claims {
            sub: user_id,
            iat: now.unix_timestamp(),
            exp: (now + self.ttl).unix_timestamp(),
            scope: granted_scope
                .map(|s| ScopeClaim { resource_type: s.resource_type, name: s.name, actions: s.actions, granted_repository_id: s.granted_repository_id }),
            typ: DOCKER_ACCESS_TOKEN_TYPE.to_string(),
            org: organization_id,
            super_admin: is_super_admin,
            api_token: api_token_id,
            scanner: false,
        };
        self.sign(&claims)
    }

    fn sign(&self, claims: &Claims) -> Result<String, DomainError> {
        encode(&Header::default(), claims, &EncodingKey::from_secret(&self.key).infra_err()?).infra_err()
    }
}

#[async_trait]
impl DockerTokenIssuerPort for JwtDockerTokenIssuer {
    fn issue(&self, user_id: Uuid, organization_id: Uuid, is_super_admin: bool, granted_scope: Option<DockerGrantedScope>) -> Result<String, DomainError> {
        self.mint(None, user_id, organization_id, is_super_admin, granted_scope)
    }

    fn issue_for_api_token(&self, api_token_id: Uuid, user_id: Uuid, organization_id: Uuid, is_super_admin: bool, granted_scope: Option<DockerGrantedScope>) -> Result<String, DomainError> {
        self.mint(Some(api_token_id), user_id, organization_id, is_super_admin, granted_scope)
    }

    fn issue_for_scanner(&self, organization_id: Uuid, repository_id: Uuid, name: &str) -> Result<String, DomainError> {
        let now = OffsetDateTime::now_utc();
        self.sign(&Claims {
            sub: Uuid::nil(),
            iat: now.unix_timestamp(),
            exp: (now + SCANNER_TOKEN_TTL).unix_timestamp(),
            scope: Some(ScopeClaim { resource_type: "repository".to_string(), name: name.to_string(), actions: vec!["pull".to_string()], granted_repository_id: Some(repository_id) }),
            typ: DOCKER_ACCESS_TOKEN_TYPE.to_string(),
            org: organization_id,
            super_admin: false,
            api_token: None,
            scanner: true,
        })
    }

    fn verify(&self, token: &str) -> Result<DockerAccessClaims, DomainError> {
        // No leeway: the library's default of 60 seconds would stretch the token's short lifetime by half again.
        let mut validation = Validation::default();
        validation.leeway = 0;
        let data = decode::<Claims>(token, &DecodingKey::from_secret(&self.key).infra_err()?, &validation).infra_err()?;
        if data.claims.typ != DOCKER_ACCESS_TOKEN_TYPE {
            return Err(DomainError::Infrastructure("not a docker access token".to_string()));
        }
        Ok(DockerAccessClaims {
            user_id: data.claims.sub,
            organization_id: data.claims.org,
            is_super_admin: data.claims.super_admin,
            granted_scope: data.claims.scope.map(|s| DockerGrantedScope {
                resource_type: s.resource_type,
                name: s.name,
                actions: s.actions,
                granted_repository_id: s.granted_repository_id,
            }),
            issued_at: OffsetDateTime::from_unix_timestamp(data.claims.iat)
                .map_err(|_| DomainError::Infrastructure("invalid iat claim".to_string()))?,
            api_token_id: data.claims.api_token,
            is_scanner: data.claims.scanner,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuing_then_verifying_with_no_scope_round_trips_the_user_id() {
        let issuer = JwtDockerTokenIssuer::new("test-secret".to_string());
        let user_id = Uuid::new_v4();
        let token = issuer.issue(user_id, Uuid::new_v4(), false, None).unwrap();
        let claims = issuer.verify(&token).unwrap();
        assert_eq!(claims.user_id, user_id);
        assert!(claims.granted_scope.is_none());
    }

    /// `issued_at` is what `TokensValidAfterCache` compares, so it must survive the round trip and equal the issuance
    /// instant.
    #[test]
    fn issuing_then_verifying_round_trips_the_issuance_instant() {
        let issuer = JwtDockerTokenIssuer::new("test-secret".to_string());
        let before = OffsetDateTime::now_utc();
        let token = issuer.issue(Uuid::new_v4(), Uuid::new_v4(), false, None).unwrap();
        let after = OffsetDateTime::now_utc();

        let claims = issuer.verify(&token).unwrap();

        assert!(claims.issued_at >= before - Duration::seconds(1), "issued_at {} predates issuance", claims.issued_at);
        assert!(claims.issued_at <= after, "issued_at {} postdates issuance", claims.issued_at);
    }

    /// A token without `iat` must fail closed rather than decode as the epoch.
    #[test]
    fn a_token_without_an_iat_claim_does_not_verify() {
        #[derive(Serialize)]
        struct LegacyClaims {
            sub: Uuid,
            exp: i64,
            scope: Option<ScopeClaim>,
            typ: String,
            org: Uuid,
            super_admin: bool,
        }
        let secret = "test-secret".to_string();
        let legacy = LegacyClaims {
            sub: Uuid::new_v4(),
            exp: (OffsetDateTime::now_utc() + Duration::minutes(2)).unix_timestamp(),
            scope: None,
            typ: DOCKER_ACCESS_TOKEN_TYPE.to_string(),
            org: Uuid::new_v4(),
            super_admin: false,
        };
        let token = encode(&Header::default(), &legacy, &EncodingKey::from_secret(&derive_signing_key(&secret, DOCKER_ACCESS_TOKEN_TYPE)).unwrap()).unwrap();

        assert!(JwtDockerTokenIssuer::new(secret).verify(&token).is_err());
    }

    #[test]
    fn a_token_issued_for_an_api_token_carries_its_id() {
        let issuer = JwtDockerTokenIssuer::new("test-secret".to_string());
        let api_token_id = Uuid::new_v4();

        let token = issuer.issue_for_api_token(api_token_id, Uuid::new_v4(), Uuid::new_v4(), false, None).unwrap();

        assert_eq!(issuer.verify(&token).unwrap().api_token_id, Some(api_token_id));
    }

    #[test]
    fn a_scanner_token_names_no_user_and_pulls_from_its_repository_only() {
        let issuer = JwtDockerTokenIssuer::new("test-secret".to_string());
        let (organization_id, repository_id) = (Uuid::new_v4(), Uuid::new_v4());

        let claims = issuer.verify(&issuer.issue_for_scanner(organization_id, repository_id, "r/i").unwrap()).unwrap();

        assert!(claims.is_scanner && !claims.is_super_admin);
        assert_eq!((claims.user_id, claims.organization_id, claims.api_token_id), (Uuid::nil(), organization_id, None));
        let scope = claims.granted_scope.unwrap();
        assert_eq!((scope.granted_repository_id, scope.name.as_str(), scope.actions), (Some(repository_id), "r/i", vec!["pull".to_string()]));
        assert!(!issuer.verify(&issuer.issue(Uuid::new_v4(), organization_id, true, None).unwrap()).unwrap().is_scanner, "a user's token is not the scanner's");
    }

    #[test]
    fn a_token_issued_without_an_api_token_carries_no_id() {
        let issuer = JwtDockerTokenIssuer::new("test-secret".to_string());

        let token = issuer.issue(Uuid::new_v4(), Uuid::new_v4(), false, None).unwrap();

        assert_eq!(issuer.verify(&token).unwrap().api_token_id, None);
    }

    #[test]
    fn issuing_then_verifying_with_a_scope_round_trips_the_granted_actions() {
        let issuer = JwtDockerTokenIssuer::new("test-secret".to_string());
        let user_id = Uuid::new_v4();
        let repository_id = Uuid::new_v4();
        let scope = DockerGrantedScope {
            resource_type: "repository".to_string(),
            name: "myrepo/myimage".to_string(),
            actions: vec!["pull".to_string()],
            granted_repository_id: Some(repository_id),
        };
        let token = issuer.issue(user_id, Uuid::new_v4(), false, Some(scope.clone())).unwrap();

        let claims = issuer.verify(&token).unwrap();

        let granted = claims.granted_scope.unwrap();
        assert_eq!(granted.actions, scope.actions);
        assert_eq!(granted.granted_repository_id, Some(repository_id));
    }

    #[test]
    fn issuing_then_verifying_round_trips_the_organization_and_super_admin_flag() {
        let issuer = JwtDockerTokenIssuer::new("test-secret".to_string());
        let organization_id = Uuid::new_v4();
        let token = issuer.issue(Uuid::new_v4(), organization_id, true, None).unwrap();

        let claims = issuer.verify(&token).unwrap();

        assert_eq!(claims.organization_id, organization_id);
        assert!(claims.is_super_admin);
    }

    #[test]
    fn verifying_a_token_signed_with_a_different_secret_fails() {
        let issuer_a = JwtDockerTokenIssuer::new("secret-a".to_string());
        let issuer_b = JwtDockerTokenIssuer::new("secret-b".to_string());
        let token = issuer_a.issue(Uuid::new_v4(), Uuid::new_v4(), false, None).unwrap();
        assert!(issuer_b.verify(&token).is_err());
    }

    #[test]
    fn a_session_token_is_rejected_by_the_docker_token_issuer() {
        let secret = "shared-secret".to_string();
        let session_issuer = crate::jwt_token_issuer::JwtTokenIssuer::new(secret.clone());
        let docker_issuer = JwtDockerTokenIssuer::new(secret);
        let session_token = artiferris_domain::user::TokenIssuerPort::issue(&session_issuer, Uuid::new_v4(), Duration::hours(12)).unwrap();

        assert!(docker_issuer.verify(&session_token).is_err(), "a session token must NOT verify as a docker access token");
    }

    #[test]
    fn a_token_lives_for_two_minutes() {
        let issuer = JwtDockerTokenIssuer::new("test-secret".to_string());
        let token = issuer.issue(Uuid::new_v4(), Uuid::new_v4(), false, None).unwrap();
        let claims = decode::<Claims>(&token, &DecodingKey::from_secret(&derive_signing_key("test-secret", DOCKER_ACCESS_TOKEN_TYPE)).unwrap(), &Validation::default()).unwrap().claims;

        assert_eq!(claims.exp - claims.iat, 120);
    }

    #[test]
    fn a_token_is_rejected_the_moment_it_expires_with_no_grace_period() {
        let expired = JwtDockerTokenIssuer::with_ttl("test-secret".to_string(), Duration::seconds(-10));
        let token = expired.issue(Uuid::new_v4(), Uuid::new_v4(), false, None).unwrap();

        assert!(JwtDockerTokenIssuer::new("test-secret".to_string()).verify(&token).is_err());
    }

    #[test]
    fn a_token_signed_with_the_raw_secret_instead_of_the_derived_key_is_rejected() {
        #[derive(Serialize)]
        struct RawClaims {
            sub: Uuid,
            iat: i64,
            exp: i64,
            scope: Option<ScopeClaim>,
            typ: String,
            org: Uuid,
            super_admin: bool,
        }
        let claims = RawClaims {
            sub: Uuid::new_v4(),
            iat: OffsetDateTime::now_utc().unix_timestamp(),
            exp: (OffsetDateTime::now_utc() + Duration::minutes(2)).unix_timestamp(),
            scope: None,
            typ: DOCKER_ACCESS_TOKEN_TYPE.to_string(),
            org: Uuid::new_v4(),
            super_admin: true,
        };
        let token = encode(&Header::default(), &claims, &EncodingKey::from_secret(b"test-secret").unwrap()).unwrap();

        assert!(JwtDockerTokenIssuer::new("test-secret".to_string()).verify(&token).is_err());
    }
}
