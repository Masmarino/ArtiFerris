import { t } from '../../shared/i18n/translator'

export type ScopeArea = 'packages' | 'repositories' | 'scans' | 'organizations' | 'admin'
export type ScopeChoice = 'none' | 'read' | 'write'

export const SCOPE_AREAS: readonly ScopeArea[] = [
  'packages',
  'repositories',
  'scans',
  'organizations',
  'admin',
]

/** What the server accepts at most in a token's repository limit. */
export const MAX_TOKEN_REPOSITORIES = 50

/** What npm and Docker need, and what every token could do before scopes. */
export const DEFAULT_SCOPE_CHOICES: Readonly<Record<ScopeArea, ScopeChoice>> = {
  packages: 'write',
  repositories: 'none',
  scans: 'none',
  organizations: 'none',
  admin: 'none',
}

/**
 * The areas a token can hold: `admin` is for administrators, and a token limited to some
 * repositories holds neither area that covers the whole instance.
 */
export function availableAreas(isAdmin: boolean, limited: boolean): ScopeArea[] {
  return SCOPE_AREAS.filter((area) =>
    area === 'admin' ? isAdmin && !limited : area !== 'organizations' || !limited,
  )
}

/** One scope per area on the wire, since `write` includes `read`. */
export function scopesFromChoices(
  areas: readonly ScopeArea[],
  choices: Readonly<Record<ScopeArea, ScopeChoice>>,
): string[] {
  return areas.filter((area) => choices[area] !== 'none').map((area) => `${area}:${choices[area]}`)
}

/** A scope in plain words. One this version does not know stays as the server wrote it. */
export function describeScope(scope: string): string {
  const [area, level] = scope.split(':')
  if (!SCOPE_AREAS.includes(area as ScopeArea) || (level !== 'read' && level !== 'write')) {
    return scope
  }
  const name = t(`tokens.scopes.areas.${area}.name`)
  return t(level === 'write' ? 'tokens.scopes.readWriteOn' : 'tokens.scopes.readOn', {
    area: name,
  })
}
