import { TokenGrant } from '../../tokens/domain/api-token.entity'

export interface AdminApiToken extends TokenGrant {
  id: string
  user_id: string
  username: string
  label: string
  created_at: string
  last_used_at: string | null
  revoked_at: string | null
}

export const ADMIN_TOKEN_PAGE_LIMIT = 500
