use std::sync::Arc;

use artiferris_domain::audit::{AdminAuditEvent, AdminAuditRecord, AuditRecord, SecurityAuditRecord};
use artiferris_domain::email::EmailPort;
use artiferris_domain::user::{Password, PasswordHasherPort, TokenIssuerPort, User, UserRepositoryPort, UserSecurityPort, Username};
use uuid::Uuid;

use crate::error::ApplicationError;

/// Burns the same CPU time as a real verification, keeping "unknown username" and "known username, wrong password" indistinguishable by response time.
const DUMMY_HASH_FOR_TIMING: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";

pub struct CreateUserUseCase {
    users: Arc<dyn UserRepositoryPort>,
    hasher: Arc<dyn PasswordHasherPort>,
}

impl CreateUserUseCase {
    pub fn new(users: Arc<dyn UserRepositoryPort>, hasher: Arc<dyn PasswordHasherPort>) -> Self {
        Self { users, hasher }
    }

    pub async fn execute(&self, organization_id: Uuid, username: &str, password: &str, is_super_admin: bool) -> Result<Uuid, ApplicationError> {
        let username = Username::parse_new(username)?;
        let password = Password::parse(password)?;
        if self.users.find_by_username(&username).await?.is_some() {
            return Err(ApplicationError::UsernameTaken);
        }
        let user = User {
            id: Uuid::new_v4(),
            username,
            password_hash: self.hasher.hash(password.as_str()).await?,
            is_super_admin,
            is_organization_admin: false,
            organization_id,
            created_at: time::OffsetDateTime::now_utc(),
            tokens_valid_after: time::OffsetDateTime::now_utc(),
            email: None,
        };
        self.users.insert(&user).await?;
        Ok(user.id)
    }
}

pub struct AuthenticateUserUseCase {
    users: Arc<dyn UserRepositoryPort>,
    hasher: Arc<dyn PasswordHasherPort>,
    tokens: Arc<dyn TokenIssuerPort>,
    system_settings: Arc<dyn artiferris_domain::system_settings::SystemSettingsPort>,
}

impl AuthenticateUserUseCase {
    pub fn new(
        users: Arc<dyn UserRepositoryPort>,
        hasher: Arc<dyn PasswordHasherPort>,
        tokens: Arc<dyn TokenIssuerPort>,
        system_settings: Arc<dyn artiferris_domain::system_settings::SystemSettingsPort>,
    ) -> Self {
        Self { users, hasher, tokens, system_settings }
    }

    pub async fn execute(&self, username: &str, password: &str) -> Result<String, ApplicationError> {
        // Every path below runs exactly one `verify` call, or an attacker could enumerate valid usernames by response timing.
        let user = match Username::parse(username) {
            Ok(username) => self.users.find_by_username(&username).await?,
            Err(_) => None,
        };
        let hash = user.as_ref().map_or(DUMMY_HASH_FOR_TIMING, |u| u.password_hash.as_str());
        let password_matches = self.hasher.verify(password, hash).await?;

        let Some(user) = user else {
            return Err(ApplicationError::InvalidCredentials);
        };
        if !password_matches {
            return Err(ApplicationError::InvalidCredentials);
        }
        let settings = self.system_settings.get(user.organization_id).await?;
        Ok(self.tokens.issue(user.id, time::Duration::hours(settings.session_ttl_hours as i64))?)
    }
}

pub struct DeleteUserUseCase {
    users: Arc<dyn UserRepositoryPort>,
}

impl DeleteUserUseCase {
    pub fn new(users: Arc<dyn UserRepositoryPort>) -> Self {
        Self { users }
    }

    /// `audit` goes in the same transaction.
    pub async fn execute(&self, id: Uuid, audit: Option<&AdminAuditRecord>) -> Result<(), ApplicationError> {
        // Refuses to delete the only super-admin; guard and write are atomic in the repository.
        if self.users.delete_unless_last_super_admin(id, audit).await? {
            Ok(())
        } else {
            Err(ApplicationError::LastSuperAdmin)
        }
    }
}

pub struct SetSuperAdminUseCase {
    users: Arc<dyn UserRepositoryPort>,
}

impl SetSuperAdminUseCase {
    pub fn new(users: Arc<dyn UserRepositoryPort>) -> Self {
        Self { users }
    }

    pub async fn execute(&self, id: Uuid, is_super_admin: bool, actor_id: Uuid) -> Result<(), ApplicationError> {
        // The audit entry is written with the change itself, and only when the flag actually flips.
        let audit = self.users.find_by_id(id).await?.filter(|target| target.is_super_admin != is_super_admin).map(|target| {
            let (user_id, organization_id) = (target.id, target.organization_id);
            let event = if is_super_admin { AdminAuditEvent::SuperAdminGranted { user_id, organization_id } } else { AdminAuditEvent::SuperAdminRevoked { user_id, organization_id } };
            AdminAuditRecord { event, actor_id: Some(actor_id) }
        });
        // Only a demotion of a current super-admin needs the "not the last one" check.
        if self.users.set_super_admin_unless_last(id, is_super_admin, audit.as_ref()).await? {
            Ok(())
        } else {
            Err(ApplicationError::LastSuperAdmin)
        }
    }
}

pub struct SetOrganizationAdminUseCase {
    users: Arc<dyn UserRepositoryPort>,
}

impl SetOrganizationAdminUseCase {
    pub fn new(users: Arc<dyn UserRepositoryPort>) -> Self {
        Self { users }
    }

    // Unlike SetSuperAdminUseCase, no "unless last" guard: an organization can validly end up with zero org-admins — the super-admin can always still manage it.
    /// `audit` goes in the same transaction.
    pub async fn execute(&self, id: Uuid, is_organization_admin: bool, audit: Option<&AdminAuditRecord>) -> Result<(), ApplicationError> {
        self.users.set_organization_admin(id, is_organization_admin, audit).await?;
        Ok(())
    }
}

pub struct ChangePasswordUseCase {
    users: Arc<dyn UserRepositoryPort>,
    security: Arc<dyn UserSecurityPort>,
    hasher: Arc<dyn PasswordHasherPort>,
    email: Arc<dyn EmailPort>,
}

impl ChangePasswordUseCase {
    pub fn new(users: Arc<dyn UserRepositoryPort>, security: Arc<dyn UserSecurityPort>, hasher: Arc<dyn PasswordHasherPort>, email: Arc<dyn EmailPort>) -> Self {
        Self { users, security, hasher, email }
    }

    /// `audit` is written in the same transaction as the new password.
    pub async fn execute(&self, user_id: Uuid, current_password: &str, new_password: &str, audit: Option<&AuditRecord>) -> Result<(), ApplicationError> {
        let user = self.users.find_by_id(user_id).await?.ok_or(ApplicationError::InvalidCredentials)?;
        if !self.hasher.verify(current_password, &user.password_hash).await? {
            return Err(ApplicationError::InvalidCredentials);
        }
        let new_password = Password::parse(new_password)?;
        let new_hash = self.hasher.hash(new_password.as_str()).await?;
        self.users.update_password(user_id, new_hash, audit).await?;

        // Best-effort: the password change already succeeded, a delivery failure must not undo it.
        if let Some(email) = crate::use_cases::mfa::verified_address(self.security.as_ref(), &user).await {
            let language = self.email.language_for(user.id).await;
            let content = crate::email_templates::password_changed(language, user.username.as_str());
            if let Err(e) = self.email.send(user.organization_id, &email, &content.subject, &content.text, &content.html).await {
                tracing::warn!("failed to send password-change notification email to {email}: {e}");
            }
        }
        Ok(())
    }
}

/// A fresh password check for an already-signed-in caller, before a sensitive action. Throttling is the caller's job.
pub struct ConfirmPasswordUseCase {
    users: Arc<dyn UserRepositoryPort>,
    hasher: Arc<dyn PasswordHasherPort>,
}

impl ConfirmPasswordUseCase {
    pub fn new(users: Arc<dyn UserRepositoryPort>, hasher: Arc<dyn PasswordHasherPort>) -> Self {
        Self { users, hasher }
    }

    pub async fn execute(&self, user_id: Uuid, password: &str) -> Result<(), ApplicationError> {
        let user = self.users.find_by_id(user_id).await?.ok_or(ApplicationError::InvalidCredentials)?;
        if self.hasher.verify(password, &user.password_hash).await? {
            Ok(())
        } else {
            Err(ApplicationError::InvalidCredentials)
        }
    }
}

/// "Sign out everywhere". Needs no password, so an SSO account can use it too.
pub struct RevokeUserSessionsUseCase {
    security: Arc<dyn UserSecurityPort>,
}

impl RevokeUserSessionsUseCase {
    pub fn new(security: Arc<dyn UserSecurityPort>) -> Self {
        Self { security }
    }

    pub async fn execute(&self, user_id: Uuid, audit: Option<&SecurityAuditRecord>) -> Result<(), ApplicationError> {
        let audit = audit.map(|record| AuditRecord::Security(record.clone()));
        self.security.revoke_sessions(user_id, audit.as_ref()).await?;
        Ok(())
    }
}

/// The address ArtiFerris writes to, for the account page: the account's email when it is verified, `None` otherwise
/// (no address, one not verified yet, or one another account of the organization holds as verified).
pub struct GetVerifiedEmailUseCase {
    users: Arc<dyn UserRepositoryPort>,
    security: Arc<dyn UserSecurityPort>,
}

impl GetVerifiedEmailUseCase {
    pub fn new(users: Arc<dyn UserRepositoryPort>, security: Arc<dyn UserSecurityPort>) -> Self {
        Self { users, security }
    }

    pub async fn execute(&self, user_id: Uuid) -> Result<Option<String>, ApplicationError> {
        let Some(user) = self.users.find_by_id(user_id).await? else {
            return Ok(None);
        };
        Ok(crate::use_cases::mfa::verified_address(self.security.as_ref(), &user).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::use_cases::verification_test_support::FakeVerification;
    use async_trait::async_trait;
    use artiferris_domain::error::DomainError;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct FakeEmail {
        sent: Mutex<Vec<(Uuid, String, String, String, String)>>,
        languages: Mutex<HashMap<Uuid, artiferris_domain::user_preferences::Language>>,
    }

    impl FakeEmail {
        fn new() -> Self {
            Self { sent: Mutex::new(Vec::new()), languages: Mutex::new(HashMap::new()) }
        }

        fn writing_to(user_id: Uuid, language: artiferris_domain::user_preferences::Language) -> Self {
            let email = Self::new();
            email.languages.lock().unwrap().insert(user_id, language);
            email
        }
    }

    #[async_trait]
    impl EmailPort for FakeEmail {
        async fn send(&self, organization_id: Uuid, to: &str, subject: &str, text_body: &str, html_body: &str) -> Result<(), DomainError> {
            self.sent.lock().unwrap().push((organization_id, to.to_string(), subject.to_string(), text_body.to_string(), html_body.to_string()));
            Ok(())
        }

        async fn language_for(&self, user_id: Uuid) -> artiferris_domain::user_preferences::Language {
            self.languages.lock().unwrap().get(&user_id).copied().unwrap_or(artiferris_domain::user_preferences::Language::FALLBACK)
        }
    }

    struct FakeUserRepository {
        users: Mutex<HashMap<Uuid, User>>,
        audits: Mutex<Vec<artiferris_domain::audit::AdminAuditRecord>>,
    }

    impl FakeUserRepository {
        fn new() -> Self {
            Self { users: Mutex::new(HashMap::new()), audits: Mutex::new(Vec::new()) }
        }
    }

    #[async_trait]
    impl UserRepositoryPort for FakeUserRepository {
        async fn find_by_id(&self, id: Uuid) -> Result<Option<User>, DomainError> {
            Ok(self.users.lock().unwrap().get(&id).cloned())
        }
        async fn find_by_username(&self, username: &Username) -> Result<Option<User>, DomainError> {
            Ok(self.users.lock().unwrap().values().find(|u| &u.username == username).cloned())
        }
        async fn find_by_email(&self, email: &str) -> Result<Option<User>, DomainError> {
            Ok(self.users.lock().unwrap().values().find(|u| u.email.as_deref() == Some(email)).cloned())
        }
        async fn list_all(&self) -> Result<Vec<User>, DomainError> {
            Ok(self.users.lock().unwrap().values().cloned().collect())
        }
        async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<User>, DomainError> {
            Ok(self.users.lock().unwrap().values().filter(|u| ids.contains(&u.id)).cloned().collect())
        }
        async fn count_by_organization(&self, organization_id: Uuid) -> Result<i64, DomainError> {
            Ok(self.users.lock().unwrap().values().filter(|u| u.organization_id == organization_id).count() as i64)
        }
        async fn search_by_organization(&self, organization_id: Uuid, query: &str, limit: i64) -> Result<Vec<User>, DomainError> {
            let query = query.to_lowercase();
            let mut matches: Vec<User> = self
                .users
                .lock()
                .unwrap()
                .values()
                .filter(|u| u.organization_id == organization_id && u.username.as_str().to_lowercase().contains(&query))
                .cloned()
                .collect();
            matches.sort_by(|a, b| a.username.as_str().cmp(b.username.as_str()));
            matches.truncate(limit as usize);
            Ok(matches)
        }
        async fn search_all_organizations(&self, query: &str, limit: i64) -> Result<Vec<User>, DomainError> {
            let query = query.to_lowercase();
            let mut matches: Vec<User> =
                self.users.lock().unwrap().values().filter(|u| u.username.as_str().to_lowercase().contains(&query)).cloned().collect();
            matches.sort_by(|a, b| a.username.as_str().cmp(b.username.as_str()));
            matches.truncate(limit as usize);
            Ok(matches)
        }
        async fn insert(&self, user: &User) -> Result<(), DomainError> {
            self.users.lock().unwrap().insert(user.id, user.clone());
            Ok(())
        }
        async fn delete(&self, id: Uuid) -> Result<(), DomainError> {
            self.users.lock().unwrap().remove(&id);
            Ok(())
        }
        async fn update_password(&self, id: Uuid, new_password_hash: String, _audit: Option<&artiferris_domain::audit::AuditRecord>) -> Result<(), DomainError> {
            if let Some(user) = self.users.lock().unwrap().get_mut(&id) {
                user.password_hash = new_password_hash;
            }
            Ok(())
        }
        async fn set_super_admin(&self, id: Uuid, is_super_admin: bool) -> Result<(), DomainError> {
            if let Some(user) = self.users.lock().unwrap().get_mut(&id) {
                user.is_super_admin = is_super_admin;
            }
            Ok(())
        }

        async fn delete_unless_last_super_admin(&self, id: Uuid, _audit: Option<&artiferris_domain::audit::AdminAuditRecord>) -> Result<bool, DomainError> {
            let mut users = self.users.lock().unwrap();
            if users.get(&id).is_some_and(|u| u.is_super_admin)
                && users.values().filter(|u| u.id != id && u.is_super_admin).count() == 0
            {
                return Ok(false);
            }
            users.remove(&id);
            Ok(true)
        }

        async fn set_super_admin_unless_last(&self, id: Uuid, is_super_admin: bool, audit: Option<&artiferris_domain::audit::AdminAuditRecord>) -> Result<bool, DomainError> {
            let mut users = self.users.lock().unwrap();
            if !is_super_admin
                && users.get(&id).is_some_and(|u| u.is_super_admin)
                && users.values().filter(|u| u.id != id && u.is_super_admin).count() == 0
            {
                return Ok(false);
            }
            if let Some(user) = users.get_mut(&id) {
                user.is_super_admin = is_super_admin;
            }
            self.audits.lock().unwrap().extend(audit.cloned());
            Ok(true)
        }

        async fn set_organization_admin(&self, id: Uuid, is_organization_admin: bool, _audit: Option<&artiferris_domain::audit::AdminAuditRecord>) -> Result<(), DomainError> {
            if let Some(user) = self.users.lock().unwrap().get_mut(&id) {
                user.is_organization_admin = is_organization_admin;
            }
            Ok(())
        }
    }

    struct FakePasswordHasher;

    #[async_trait]
    impl PasswordHasherPort for FakePasswordHasher {
        async fn hash(&self, plain_password: &str) -> Result<String, DomainError> {
            Ok(format!("hashed:{plain_password}"))
        }
        async fn verify(&self, plain_password: &str, hash: &str) -> Result<bool, DomainError> {
            Ok(hash == format!("hashed:{plain_password}"))
        }
    }

    /// Same as [`FakePasswordHasher`], but counts `verify` calls.
    struct RecordingPasswordHasher {
        verify_calls: AtomicUsize,
    }

    impl RecordingPasswordHasher {
        fn new() -> Self {
            Self { verify_calls: AtomicUsize::new(0) }
        }

        fn verify_calls(&self) -> usize {
            self.verify_calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl PasswordHasherPort for RecordingPasswordHasher {
        async fn hash(&self, plain_password: &str) -> Result<String, DomainError> {
            Ok(format!("hashed:{plain_password}"))
        }
        async fn verify(&self, plain_password: &str, hash: &str) -> Result<bool, DomainError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            Ok(hash == format!("hashed:{plain_password}"))
        }
    }

    struct FakeTokenIssuer;

    #[async_trait]
    impl TokenIssuerPort for FakeTokenIssuer {
        fn issue(&self, user_id: Uuid, _ttl: time::Duration) -> Result<String, DomainError> {
            Ok(format!("token:{user_id}"))
        }
        fn verify(&self, token: &str) -> Result<artiferris_domain::user::VerifiedToken, DomainError> {
            let user_id = token
                .strip_prefix("token:")
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or_else(|| DomainError::InvalidUsername("bad token".to_string()))?;
            Ok(artiferris_domain::user::VerifiedToken { user_id, issued_at: time::OffsetDateTime::now_utc() })
        }
    }

    struct FakeSystemSettings;

    #[async_trait]
    impl artiferris_domain::system_settings::SystemSettingsPort for FakeSystemSettings {
        async fn get(&self, _organization_id: Uuid) -> Result<artiferris_domain::system_settings::SystemSettings, DomainError> {
            Ok(artiferris_domain::system_settings::SystemSettings::defaults())
        }
        async fn update(&self, _organization_id: Uuid, _settings: &artiferris_domain::system_settings::SystemSettings, _audit: Option<&artiferris_domain::audit::AdminAuditRecord>) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn creates_a_user_successfully() {
        let use_case = CreateUserUseCase::new(Arc::new(FakeUserRepository::new()), Arc::new(FakePasswordHasher));
        let id = use_case.execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false).await.unwrap();
        assert_ne!(id, Uuid::nil());
    }

    #[tokio::test]
    async fn rejects_a_username_using_the_reserved_prefix() {
        let use_case = CreateUserUseCase::new(Arc::new(FakeUserRepository::new()), Arc::new(FakePasswordHasher));
        let err = use_case.execute(Uuid::new_v4(), "artiferris-npm", "sup3r-s3cret!", false).await.unwrap_err();
        assert!(matches!(err, ApplicationError::Domain(DomainError::ReservedName(_))));
    }

    #[tokio::test]
    async fn rejects_a_duplicate_username() {
        let users = Arc::new(FakeUserRepository::new());
        let use_case = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        use_case.execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let err = use_case.execute(Uuid::new_v4(), "florian", "another-s3cret!", false).await.unwrap_err();
        assert!(matches!(err, ApplicationError::UsernameTaken));
    }

    #[tokio::test]
    async fn authenticates_with_correct_credentials() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        create.execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false).await.unwrap();

        let authenticate = AuthenticateUserUseCase::new(users, Arc::new(FakePasswordHasher), Arc::new(FakeTokenIssuer), Arc::new(FakeSystemSettings));
        let token = authenticate.execute("florian", "sup3r-s3cret!").await.unwrap();
        assert!(token.starts_with("token:"));
    }

    #[tokio::test]
    async fn rejects_wrong_password() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        create.execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false).await.unwrap();

        let authenticate = AuthenticateUserUseCase::new(users, Arc::new(FakePasswordHasher), Arc::new(FakeTokenIssuer), Arc::new(FakeSystemSettings));
        let err = authenticate.execute("florian", "wrong").await.unwrap_err();
        assert!(matches!(err, ApplicationError::InvalidCredentials));
    }

    /// Timing itself is too flaky to assert on; instead proves the mechanism: exactly one verify call regardless of whether the username exists.
    #[tokio::test]
    async fn an_unknown_username_still_costs_one_password_verification() {
        let users = Arc::new(FakeUserRepository::new());
        CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher))
            .execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false)
            .await
            .unwrap();

        let known_hasher = Arc::new(RecordingPasswordHasher::new());
        let authenticate = AuthenticateUserUseCase::new(users.clone(), known_hasher.clone(), Arc::new(FakeTokenIssuer), Arc::new(FakeSystemSettings));
        let err = authenticate.execute("florian", "wrong-password").await.unwrap_err();
        assert!(matches!(err, ApplicationError::InvalidCredentials));
        assert_eq!(known_hasher.verify_calls(), 1);

        let unknown_hasher = Arc::new(RecordingPasswordHasher::new());
        let authenticate = AuthenticateUserUseCase::new(users.clone(), unknown_hasher.clone(), Arc::new(FakeTokenIssuer), Arc::new(FakeSystemSettings));
        let err = authenticate.execute("nobody-here", "wrong-password").await.unwrap_err();
        assert!(matches!(err, ApplicationError::InvalidCredentials));
        assert_eq!(unknown_hasher.verify_calls(), 1, "unknown usernames must still pay the hashing cost");

        let malformed_hasher = Arc::new(RecordingPasswordHasher::new());
        let authenticate = AuthenticateUserUseCase::new(users, malformed_hasher.clone(), Arc::new(FakeTokenIssuer), Arc::new(FakeSystemSettings));
        let err = authenticate.execute("!!", "wrong-password").await.unwrap_err();
        assert!(matches!(err, ApplicationError::InvalidCredentials));
        assert_eq!(malformed_hasher.verify_calls(), 1);
    }

    #[tokio::test]
    async fn rejects_a_password_shorter_than_the_minimum() {
        let use_case = CreateUserUseCase::new(Arc::new(FakeUserRepository::new()), Arc::new(FakePasswordHasher));

        let err = use_case.execute(Uuid::new_v4(), "florian", "s3cret!", false).await.unwrap_err();

        assert!(matches!(err, ApplicationError::Domain(DomainError::PasswordTooShort)), "got {err:?}");
    }

    #[tokio::test]
    async fn accepts_a_password_of_exactly_the_minimum_length() {
        let use_case = CreateUserUseCase::new(Arc::new(FakeUserRepository::new()), Arc::new(FakePasswordHasher));

        let id = use_case.execute(Uuid::new_v4(), "florian", "s3cret!8", false).await.unwrap();

        assert_ne!(id, Uuid::nil());
    }

    #[tokio::test]
    async fn deletes_a_user() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false).await.unwrap();

        let delete = DeleteUserUseCase::new(users.clone());
        delete.execute(id, None).await.unwrap();

        assert!(users.find_by_id(id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn refuses_to_delete_the_only_super_admin() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let admin_id = create.execute(Uuid::new_v4(), "admin", "sup3r-s3cret!", true).await.unwrap();
        create.execute(Uuid::new_v4(), "regular", "sup3r-s3cret!", false).await.unwrap();

        let delete = DeleteUserUseCase::new(users.clone());
        let err = delete.execute(admin_id, None).await.unwrap_err();

        assert!(matches!(err, ApplicationError::LastSuperAdmin));
        assert!(users.find_by_id(admin_id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn deletes_a_super_admin_when_another_one_remains() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let first_admin = create.execute(Uuid::new_v4(), "admin", "sup3r-s3cret!", true).await.unwrap();
        create.execute(Uuid::new_v4(), "second-admin", "sup3r-s3cret!", true).await.unwrap();

        let delete = DeleteUserUseCase::new(users.clone());
        delete.execute(first_admin, None).await.unwrap();

        assert!(users.find_by_id(first_admin).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn deleting_an_unknown_user_stays_idempotent() {
        let users = Arc::new(FakeUserRepository::new());
        let delete = DeleteUserUseCase::new(users.clone());

        delete.execute(Uuid::new_v4(), None).await.unwrap();
    }

    #[tokio::test]
    async fn changes_the_password_with_the_correct_current_password() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "old-s3cret!", false).await.unwrap();

        let change_password = ChangePasswordUseCase::new(users.clone(), Arc::new(FakeVerification::nobody()), Arc::new(FakePasswordHasher), Arc::new(FakeEmail::new()));
        change_password.execute(id, "old-s3cret!", "new-s3cret!", None).await.unwrap();

        let authenticate = AuthenticateUserUseCase::new(users, Arc::new(FakePasswordHasher), Arc::new(FakeTokenIssuer), Arc::new(FakeSystemSettings));
        let token = authenticate.execute("florian", "new-s3cret!").await.unwrap();
        assert!(token.starts_with("token:"));
    }

    #[tokio::test]
    async fn sends_a_notification_email_when_the_user_has_a_verified_one_on_file() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "old-s3cret!", false).await.unwrap();
        let mut user = users.find_by_id(id).await.unwrap().unwrap();
        user.email = Some("florian@example.com".to_string());
        users.insert(&user).await.unwrap();

        let email = Arc::new(FakeEmail::new());
        let change_password = ChangePasswordUseCase::new(users, Arc::new(FakeVerification::of(&[&user])), Arc::new(FakePasswordHasher), email.clone());
        change_password.execute(id, "old-s3cret!", "new-s3cret!", None).await.unwrap();

        let sent = email.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, "florian@example.com");
        assert!(sent[0].3.contains("has just been changed"), "a user with no language chosen is written to in English: {}", sent[0].3);
        assert!(sent[0].4.contains("florian"));
    }

    #[tokio::test]
    async fn writes_the_notification_in_the_language_the_user_chose() {
        use artiferris_domain::user_preferences::Language;
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "old-s3cret!", false).await.unwrap();
        let mut user = users.find_by_id(id).await.unwrap().unwrap();
        user.email = Some("florian@example.com".to_string());
        users.insert(&user).await.unwrap();

        for (language, phrase) in [(Language::Fr, "vient d'être modifié"), (Language::De, "wurde gerade geändert"), (Language::Es, "se acaba de cambiar"), (Language::It, "è stata appena modificata")] {
            let email = Arc::new(FakeEmail::writing_to(id, language));
            let change_password = ChangePasswordUseCase::new(users.clone(), Arc::new(FakeVerification::of(&[&user])), Arc::new(FakePasswordHasher), email.clone());
            change_password.execute(id, "old-s3cret!", "old-s3cret!", None).await.unwrap();

            let sent = email.sent.lock().unwrap();
            assert!(sent[0].3.contains(phrase), "{language:?}: {}", sent[0].3);
            assert!(sent[0].4.contains(&format!(r#"<html lang="{}">"#, language.as_str())));
        }
    }

    #[tokio::test]
    async fn skips_the_email_when_the_address_on_file_was_never_verified() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "old-s3cret!", false).await.unwrap();
        let mut user = users.find_by_id(id).await.unwrap().unwrap();
        user.email = Some("victim@example.com".to_string());
        users.insert(&user).await.unwrap();

        let email = Arc::new(FakeEmail::new());
        let change_password = ChangePasswordUseCase::new(users, Arc::new(FakeVerification::nobody()), Arc::new(FakePasswordHasher), email.clone());
        change_password.execute(id, "old-s3cret!", "new-s3cret!", None).await.unwrap();

        assert!(email.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn skips_the_email_when_the_user_has_none_on_file() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "old-s3cret!", false).await.unwrap();

        let email = Arc::new(FakeEmail::new());
        let change_password = ChangePasswordUseCase::new(users, Arc::new(FakeVerification::nobody()), Arc::new(FakePasswordHasher), email.clone());
        change_password.execute(id, "old-s3cret!", "new-s3cret!", None).await.unwrap();

        assert!(email.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rejects_the_wrong_current_password() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "old-s3cret!", false).await.unwrap();

        let change_password = ChangePasswordUseCase::new(users.clone(), Arc::new(FakeVerification::nobody()), Arc::new(FakePasswordHasher), Arc::new(FakeEmail::new()));
        let err = change_password.execute(id, "wrong", "new-s3cret!", None).await.unwrap_err();

        assert!(matches!(err, ApplicationError::InvalidCredentials));
        let authenticate = AuthenticateUserUseCase::new(users, Arc::new(FakePasswordHasher), Arc::new(FakeTokenIssuer), Arc::new(FakeSystemSettings));
        assert!(authenticate.execute("florian", "old-s3cret!").await.is_ok(), "old password must still work after a rejected change");
    }

    #[tokio::test]
    async fn rejects_a_new_password_shorter_than_the_minimum() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "old-s3cret!", false).await.unwrap();

        let change_password = ChangePasswordUseCase::new(users.clone(), Arc::new(FakeVerification::nobody()), Arc::new(FakePasswordHasher), Arc::new(FakeEmail::new()));
        let err = change_password.execute(id, "old-s3cret!", "short", None).await.unwrap_err();

        assert!(matches!(err, ApplicationError::Domain(DomainError::PasswordTooShort)), "got {err:?}");
    }

    #[tokio::test]
    async fn promotes_a_regular_user_to_super_admin() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let organization_id = Uuid::new_v4();
        let id = create.execute(organization_id, "florian", "sup3r-s3cret!", false).await.unwrap();
        let actor = Uuid::new_v4();

        let use_case = SetSuperAdminUseCase::new(users.clone());
        use_case.execute(id, true, actor).await.unwrap();

        assert!(users.find_by_id(id).await.unwrap().unwrap().is_super_admin);
        let audits = users.audits.lock().unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].actor_id, Some(actor));
        assert!(matches!(&audits[0].event, AdminAuditEvent::SuperAdminGranted { user_id, organization_id: org } if *user_id == id && *org == organization_id));
    }

    #[tokio::test]
    async fn refuses_to_demote_the_only_super_admin() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let admin_id = create.execute(Uuid::new_v4(), "admin", "sup3r-s3cret!", true).await.unwrap();

        let use_case = SetSuperAdminUseCase::new(users.clone());
        let err = use_case.execute(admin_id, false, Uuid::new_v4()).await.unwrap_err();

        assert!(matches!(err, ApplicationError::LastSuperAdmin));
        assert!(users.find_by_id(admin_id).await.unwrap().unwrap().is_super_admin);
        assert!(users.audits.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn demotes_a_super_admin_when_another_one_remains() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let first_admin = create.execute(Uuid::new_v4(), "admin", "sup3r-s3cret!", true).await.unwrap();
        create.execute(Uuid::new_v4(), "second-admin", "sup3r-s3cret!", true).await.unwrap();

        let use_case = SetSuperAdminUseCase::new(users.clone());
        use_case.execute(first_admin, false, Uuid::new_v4()).await.unwrap();

        assert!(!users.find_by_id(first_admin).await.unwrap().unwrap().is_super_admin);
        assert!(matches!(&users.audits.lock().unwrap()[0].event, AdminAuditEvent::SuperAdminRevoked { user_id, .. } if *user_id == first_admin));
    }

    #[tokio::test]
    async fn promoting_an_already_super_admin_user_is_a_no_op() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let admin_id = create.execute(Uuid::new_v4(), "admin", "sup3r-s3cret!", true).await.unwrap();

        let use_case = SetSuperAdminUseCase::new(users.clone());
        use_case.execute(admin_id, true, Uuid::new_v4()).await.unwrap();

        assert!(users.find_by_id(admin_id).await.unwrap().unwrap().is_super_admin);
        assert!(users.audits.lock().unwrap().is_empty(), "no change, nothing to audit");
    }

    #[tokio::test]
    async fn promotes_a_regular_member_to_organization_admin() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false).await.unwrap();

        let use_case = SetOrganizationAdminUseCase::new(users.clone());
        use_case.execute(id, true, None).await.unwrap();

        assert!(users.find_by_id(id).await.unwrap().unwrap().is_organization_admin);
    }

    #[tokio::test]
    async fn demotes_an_organization_admin() {
        let users = Arc::new(FakeUserRepository::new());
        let create = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher));
        let id = create.execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let use_case = SetOrganizationAdminUseCase::new(users.clone());
        use_case.execute(id, true, None).await.unwrap();

        use_case.execute(id, false, None).await.unwrap();

        assert!(!users.find_by_id(id).await.unwrap().unwrap().is_organization_admin);
    }

    #[tokio::test]
    async fn confirming_a_password_accepts_only_the_right_one_for_a_known_user() {
        let users = Arc::new(FakeUserRepository::new());
        let id = CreateUserUseCase::new(users.clone(), Arc::new(FakePasswordHasher)).execute(Uuid::new_v4(), "florian", "sup3r-s3cret!", false).await.unwrap();
        let confirm = ConfirmPasswordUseCase::new(users, Arc::new(FakePasswordHasher));

        confirm.execute(id, "sup3r-s3cret!").await.unwrap();

        assert!(matches!(confirm.execute(id, "wrong").await, Err(ApplicationError::InvalidCredentials)));
        assert!(matches!(confirm.execute(Uuid::new_v4(), "sup3r-s3cret!").await, Err(ApplicationError::InvalidCredentials)));
    }

    struct FakeSecurity {
        revoked: Mutex<Vec<Uuid>>,
    }

    #[async_trait]
    impl UserSecurityPort for FakeSecurity {
        async fn revoke_sessions(&self, id: Uuid, _audit: Option<&artiferris_domain::audit::AuditRecord>) -> Result<(), DomainError> {
            self.revoked.lock().unwrap().push(id);
            Ok(())
        }
        async fn find_by_verified_email(&self, _organization_id: Uuid, _email: &str) -> Result<Option<User>, DomainError> {
            Ok(None)
        }
        async fn insert_with_verified_email(&self, _user: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn activate_invited(&self, _id: Uuid, _username: &artiferris_domain::user::Username, _new_password_hash: String, _audit: Option<&artiferris_domain::audit::AuditRecord>) -> Result<(), DomainError> {
            unreachable!("not exercised by these tests")
        }
        async fn mark_email_verified(&self, _id: Uuid) -> Result<bool, DomainError> {
            Ok(false)
        }
    }

    #[tokio::test]
    async fn signing_out_everywhere_revokes_that_users_sessions_only() {
        let security = Arc::new(FakeSecurity { revoked: Mutex::new(Vec::new()) });
        let user_id = Uuid::new_v4();

        RevokeUserSessionsUseCase::new(security.clone()).execute(user_id, None).await.unwrap();

        assert_eq!(*security.revoked.lock().unwrap(), vec![user_id]);
    }

    /// Holds one verified address, for one account.
    struct OneVerifiedAddress {
        holder: Option<User>,
    }

    #[async_trait]
    impl UserSecurityPort for OneVerifiedAddress {
        async fn revoke_sessions(&self, _id: Uuid, _audit: Option<&artiferris_domain::audit::AuditRecord>) -> Result<(), DomainError> {
            unreachable!("not exercised by these tests")
        }
        async fn find_by_verified_email(&self, organization_id: Uuid, email: &str) -> Result<Option<User>, DomainError> {
            Ok(self.holder.clone().filter(|holder| holder.organization_id == organization_id && holder.email.as_deref().is_some_and(|held| held.eq_ignore_ascii_case(email))))
        }
        async fn insert_with_verified_email(&self, _user: &User) -> Result<(), DomainError> {
            unreachable!("not exercised by these tests")
        }
        async fn activate_invited(&self, _id: Uuid, _username: &artiferris_domain::user::Username, _new_password_hash: String, _audit: Option<&artiferris_domain::audit::AuditRecord>) -> Result<(), DomainError> {
            unreachable!("not exercised by these tests")
        }
        async fn mark_email_verified(&self, _id: Uuid) -> Result<bool, DomainError> {
            unreachable!("not exercised by these tests")
        }
    }

    fn account_with_email(email: Option<&str>) -> User {
        User {
            id: Uuid::new_v4(),
            username: Username::parse("florian").unwrap(),
            password_hash: "hashed".to_string(),
            is_super_admin: false,
            is_organization_admin: false,
            organization_id: Uuid::new_v4(),
            created_at: time::OffsetDateTime::now_utc(),
            tokens_valid_after: time::OffsetDateTime::now_utc(),
            email: email.map(str::to_string),
        }
    }

    async fn verified_email_of(user: &User, verified_holder: Option<User>) -> Option<String> {
        let users = Arc::new(FakeUserRepository::new());
        users.users.lock().unwrap().insert(user.id, user.clone());
        let use_case = GetVerifiedEmailUseCase::new(users, Arc::new(OneVerifiedAddress { holder: verified_holder }));
        use_case.execute(user.id).await.unwrap()
    }

    #[tokio::test]
    async fn the_account_page_shows_the_address_when_it_is_verified_for_that_account() {
        let user = account_with_email(Some("florian@corp.example"));

        assert_eq!(verified_email_of(&user, Some(user.clone())).await.as_deref(), Some("florian@corp.example"));
    }

    #[tokio::test]
    async fn the_account_page_shows_no_address_that_is_not_verified_or_held_by_another_account() {
        let user = account_with_email(Some("florian@corp.example"));
        let other_holder = User { id: Uuid::new_v4(), ..user.clone() };

        assert_eq!(verified_email_of(&user, None).await, None);
        assert_eq!(verified_email_of(&user, Some(other_holder)).await, None);
        assert_eq!(verified_email_of(&account_with_email(None), None).await, None);
    }

    #[tokio::test]
    async fn the_account_page_shows_no_address_for_an_account_that_is_gone() {
        let use_case = GetVerifiedEmailUseCase::new(Arc::new(FakeUserRepository::new()), Arc::new(OneVerifiedAddress { holder: None }));

        assert_eq!(use_case.execute(Uuid::new_v4()).await.unwrap(), None);
    }
}
