import { InjectionToken } from '@angular/core'
import { Observable } from 'rxjs'
import { ApiToken, CreatedApiToken, NewApiToken } from '../domain/api-token.entity'

export interface ApiTokenPort {
  list(): Observable<ApiToken[]>
  create(token: NewApiToken): Observable<CreatedApiToken>
  revoke(id: string): Observable<void>
}

export const API_TOKEN_PORT = new InjectionToken<ApiTokenPort>('ApiTokenPort')
