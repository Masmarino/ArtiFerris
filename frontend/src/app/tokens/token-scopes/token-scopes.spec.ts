import { TestBed } from '@angular/core/testing'
import { TokenGrant } from '../domain/api-token.entity'
import { TokenScopes } from './token-scopes'

function render(grant: TokenGrant): string[] {
  const fixture = TestBed.createComponent(TokenScopes)
  fixture.componentRef.setInput('grant', grant)
  fixture.detectChanges()
  return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('span')).map(
    (each) => each.textContent?.trim() ?? '',
  )
}

describe('TokenScopes', () => {
  it('names each scope', () => {
    expect(render({ scopes: ['packages:read', 'scans:write'], repositories: null })).toEqual([
      'Paquets : lecture',
      'Analyses : lecture et écriture',
    ])
  })

  it('says a token from before scopes only opens npm and Docker', () => {
    expect(render({ scopes: null, repositories: null })).toEqual(['npm et Docker'])
  })

  it('names the repositories a token is limited to, deleted ones included', () => {
    const repositories = [
      { id: '1', name: 'libs' },
      { id: '2', name: null },
    ]

    expect(render({ scopes: ['packages:read'], repositories })).toEqual([
      'Paquets : lecture',
      'Limité à : libs, dépôt supprimé',
    ])
  })
})
