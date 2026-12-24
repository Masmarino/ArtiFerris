/** What a token may do. */
export interface TokenGrant {
  /** `null`: a token from before scopes, for npm and Docker only. */
  scopes: string[] | null
  /** `null`: every repository its owner can reach. */
  repositories: TokenRepository[] | null
}

export interface TokenRepository {
  id: string
  /** `null` once the repository is deleted. */
  name: string | null
}

export interface ApiToken extends TokenGrant {
  id: string
  label: string
  created_at: string
  last_used_at: string | null
}

export const API_TOKEN_LIFETIME_DAYS = { session: 7, reauthenticated: 365 } as const

export interface NewApiToken {
  label: string
  scopes: string[]
  /** `null`: not limited to some repositories. */
  repositoryIds: string[] | null
  /** With it, the token lasts 365 days instead of 7. */
  currentPassword: string | null
}

export interface CreatedApiToken {
  id: string
  token: string
}
