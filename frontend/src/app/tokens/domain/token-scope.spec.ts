import {
  DEFAULT_SCOPE_CHOICES,
  availableAreas,
  describeScope,
  scopesFromChoices,
} from './token-scope'

describe('token scopes', () => {
  it('offers administration to administrators only', () => {
    expect(availableAreas(false, false)).not.toContain('admin')
    expect(availableAreas(true, false)).toContain('admin')
  })

  it('offers no instance-wide area to a token limited to some repositories', () => {
    expect(availableAreas(true, true)).toEqual(['packages', 'repositories', 'scans'])
  })

  it('sends one scope per chosen area, and none for an area that is not offered', () => {
    const choices = { ...DEFAULT_SCOPE_CHOICES, scans: 'read', admin: 'write' } as const

    expect(scopesFromChoices(availableAreas(false, false), choices)).toEqual([
      'packages:write',
      'scans:read',
    ])
  })

  it('names a scope in plain words, and leaves an unknown one as it is', () => {
    expect(describeScope('packages:write')).toBe('Paquets : lecture et écriture')
    expect(describeScope('scans:read')).toBe('Analyses : lecture')
    expect(describeScope('signatures:read')).toBe('signatures:read')
  })
})
