use std::fmt;
use std::str::FromStr;

use uuid::Uuid;

use crate::error::DomainError;

/// Most repositories one token can be limited to.
pub const MAX_TOKEN_REPOSITORIES: usize = 50;

/// What a scope is about. Written `area:level`, the way FerrisGit writes its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeArea {
    /// Repositories themselves: settings, visibility, groups, permissions.
    Repositories,
    /// What they hold, over the REST API, npm and Docker alike.
    Packages,
    /// Vulnerability scans and audits.
    Scans,
    /// Organizations and their users.
    Organizations,
    /// `/api/admin/...` and the audit log.
    Admin,
}

impl ScopeArea {
    pub const ALL: [ScopeArea; 5] = [ScopeArea::Repositories, ScopeArea::Packages, ScopeArea::Scans, ScopeArea::Organizations, ScopeArea::Admin];

    pub fn as_str(self) -> &'static str {
        match self {
            ScopeArea::Repositories => "repositories",
            ScopeArea::Packages => "packages",
            ScopeArea::Scans => "scans",
            ScopeArea::Organizations => "organizations",
            ScopeArea::Admin => "admin",
        }
    }
}

/// Ordered: `write` includes `read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScopeLevel {
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenScope {
    pub area: ScopeArea,
    pub level: ScopeLevel,
}

impl TokenScope {
    pub const PACKAGES_READ: TokenScope = TokenScope::new(ScopeArea::Packages, ScopeLevel::Read);
    pub const PACKAGES_WRITE: TokenScope = TokenScope::new(ScopeArea::Packages, ScopeLevel::Write);

    pub const fn new(area: ScopeArea, level: ScopeLevel) -> Self {
        Self { area, level }
    }

    pub fn covers(self, required: TokenScope) -> bool {
        self.area == required.area && self.level >= required.level
    }
}

impl fmt::Display for TokenScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.level {
            ScopeLevel::Read => "read",
            ScopeLevel::Write => "write",
        };
        write!(f, "{}:{level}", self.area.as_str())
    }
}

impl FromStr for TokenScope {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let unknown = || DomainError::Validation(format!("unknown scope: {value}"));
        let (area, level) = value.split_once(':').ok_or_else(unknown)?;
        let area = ScopeArea::ALL.into_iter().find(|candidate| candidate.as_str() == area).ok_or_else(unknown)?;
        let level = match level {
            "read" => ScopeLevel::Read,
            "write" => ScopeLevel::Write,
            _ => return Err(unknown()),
        };
        Ok(TokenScope { area, level })
    }
}

/// What an API token may do, before its owner's own rights are applied: a token reaches the intersection of the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenGrant {
    /// A token made before scopes existed: npm and Docker with all of its owner's rights, and nothing on the REST API.
    Legacy,
    Scoped {
        scopes: Vec<TokenScope>,
        /// `None` for every repository its owner can reach. Kept on the token rather than in a join table: deleting
        /// the last listed repository must leave a token that opens nothing, not one that opens everything.
        repositories: Option<Vec<Uuid>>,
    },
}

impl TokenGrant {
    /// A token made without saying what it is for: publishing and installing, as before scopes.
    pub fn packages() -> Self {
        Self::Scoped { scopes: vec![TokenScope::PACKAGES_WRITE], repositories: None }
    }

    /// Checks what a request asks for. `owner_is_admin` is a super-admin or an organization admin: `admin` would be
    /// refused to anyone else anyway, but a later promotion must not wake up an old token.
    pub fn requested(scopes: &[String], repositories: Option<Vec<Uuid>>, owner_is_admin: bool) -> Result<Self, DomainError> {
        if scopes.is_empty() {
            return Err(DomainError::Validation("at least one scope is required".to_string()));
        }
        let mut parsed: Vec<TokenScope> = Vec::with_capacity(ScopeArea::ALL.len());
        for value in scopes {
            let scope: TokenScope = value.parse()?;
            if !parsed.contains(&scope) {
                parsed.push(scope);
            }
        }
        if !owner_is_admin && parsed.iter().any(|scope| scope.area == ScopeArea::Admin) {
            return Err(DomainError::Validation("only an administrator can create a token with the admin scope".to_string()));
        }
        let repositories = repositories.map(|ids| limited_to(ids, &parsed)).transpose()?;
        Ok(Self::Scoped { scopes: parsed, repositories })
    }

    /// Reads back what `stored_scopes` and `stored_repositories` wrote. A scope this version does not know opens
    /// nothing.
    pub fn from_stored(scopes: Option<Vec<String>>, repositories: Option<Vec<Uuid>>) -> Self {
        match scopes {
            None => Self::Legacy,
            Some(scopes) => Self::Scoped { scopes: scopes.iter().filter_map(|scope| scope.parse().ok()).collect(), repositories },
        }
    }

    /// `None` for a token that predates scopes.
    pub fn stored_scopes(&self) -> Option<Vec<String>> {
        match self {
            Self::Legacy => None,
            Self::Scoped { scopes, .. } => Some(scopes.iter().map(ToString::to_string).collect()),
        }
    }

    /// The repositories the token is limited to, `None` when it is not limited.
    pub fn repositories(&self) -> Option<&[Uuid]> {
        match self {
            Self::Legacy => None,
            Self::Scoped { repositories, .. } => repositories.as_deref(),
        }
    }

    pub fn allows(&self, required: TokenScope) -> bool {
        match self {
            Self::Legacy => required.area == ScopeArea::Packages,
            Self::Scoped { scopes, .. } => scopes.iter().any(|scope| scope.covers(required)),
        }
    }

    pub fn reaches(&self, repository_id: Uuid) -> bool {
        self.repositories().is_none_or(|ids| ids.contains(&repository_id))
    }
}

fn limited_to(mut ids: Vec<Uuid>, scopes: &[TokenScope]) -> Result<Vec<Uuid>, DomainError> {
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Err(DomainError::Validation("a token limited to repositories needs at least one".to_string()));
    }
    if ids.len() > MAX_TOKEN_REPOSITORIES {
        return Err(DomainError::Validation(format!("a token can be limited to at most {MAX_TOKEN_REPOSITORIES} repositories")));
    }
    if let Some(scope) = scopes.iter().find(|scope| matches!(scope.area, ScopeArea::Organizations | ScopeArea::Admin)) {
        return Err(DomainError::Validation(format!("a token limited to repositories cannot hold {scope}, which is not about a repository")));
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(value: &str) -> TokenScope {
        value.parse().unwrap()
    }

    fn scopes(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    fn message(result: Result<TokenGrant, DomainError>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn every_scope_reads_back_as_it_is_written() {
        for area in ScopeArea::ALL {
            for level in [ScopeLevel::Read, ScopeLevel::Write] {
                let written = TokenScope::new(area, level).to_string();
                assert_eq!(scope(&written), TokenScope::new(area, level), "{written}");
            }
        }
    }

    #[test]
    fn a_malformed_or_unknown_scope_is_refused() {
        for value in ["", "packages", "packages:", ":read", "packages:admin", "Packages:read", "packages:read ", "issues:read", "packages:read:write"] {
            assert!(value.parse::<TokenScope>().is_err(), "{value:?}");
        }
    }

    #[test]
    fn write_includes_read_but_not_the_reverse_and_never_another_area() {
        assert!(scope("packages:write").covers(scope("packages:read")));
        assert!(!scope("packages:read").covers(scope("packages:write")));
        assert!(!scope("packages:write").covers(scope("repositories:read")));
    }

    #[test]
    fn a_token_from_before_scopes_opens_packages_only() {
        let legacy = TokenGrant::from_stored(None, None);
        assert_eq!(legacy, TokenGrant::Legacy);
        assert!(legacy.allows(scope("packages:write")));
        assert!(!legacy.allows(scope("repositories:read")));
        assert!(legacy.reaches(Uuid::new_v4()));
    }

    #[test]
    fn a_stored_grant_reads_back_and_an_unknown_scope_opens_nothing() {
        let repository = Uuid::new_v4();
        let grant = TokenGrant::requested(&scopes(&["packages:read", "packages:read", "scans:write"]), Some(vec![repository, repository]), false).unwrap();
        let read_back = TokenGrant::from_stored(grant.stored_scopes(), grant.repositories().map(<[Uuid]>::to_vec));
        assert_eq!(read_back, grant);
        assert_eq!(grant.stored_scopes().unwrap(), ["packages:read", "scans:write"], "a repeat counts once");

        let unknown = TokenGrant::from_stored(Some(scopes(&["future:write"])), None);
        assert!(ScopeArea::ALL.into_iter().all(|area| !unknown.allows(TokenScope::new(area, ScopeLevel::Read))));
    }

    #[test]
    fn a_limited_token_reaches_its_repositories_and_no_other() {
        let mine = Uuid::new_v4();
        let grant = TokenGrant::requested(&scopes(&["packages:read"]), Some(vec![mine]), false).unwrap();
        assert!(grant.reaches(mine));
        assert!(!grant.reaches(Uuid::new_v4()));
        assert!(!TokenGrant::from_stored(Some(scopes(&["packages:read"])), Some(vec![])).reaches(mine), "an emptied list opens nothing");
    }

    #[test]
    fn a_request_needs_a_scope_and_a_sensible_limit() {
        assert!(message(TokenGrant::requested(&[], None, true)).contains("at least one scope"));
        assert!(message(TokenGrant::requested(&scopes(&["packages:read"]), Some(vec![]), true)).contains("needs at least one"));
        let too_many = (0..=MAX_TOKEN_REPOSITORIES).map(|_| Uuid::new_v4()).collect();
        assert!(message(TokenGrant::requested(&scopes(&["packages:read"]), Some(too_many), true)).contains("at most 50"));
        for area in ["organizations:read", "admin:read"] {
            assert!(message(TokenGrant::requested(&scopes(&[area]), Some(vec![Uuid::new_v4()]), true)).contains(area));
        }
    }

    #[test]
    fn only_an_administrator_can_hold_the_admin_scope() {
        assert!(message(TokenGrant::requested(&scopes(&["admin:read"]), None, false)).contains("administrator"));
        assert!(TokenGrant::requested(&scopes(&["admin:read"]), None, true).is_ok());
    }
}
