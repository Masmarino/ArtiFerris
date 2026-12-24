import { Injectable, inject } from '@angular/core'
import { HttpClient } from '@angular/common/http'
import { Observable } from 'rxjs'
import { ApiToken, CreatedApiToken, NewApiToken } from '../domain/api-token.entity'
import { ApiTokenPort } from '../application/api-token.port'
import { apiPath } from '../../shared/api-path'

@Injectable()
export class HttpApiTokenAdapter implements ApiTokenPort {
  private readonly http = inject(HttpClient)

  list(): Observable<ApiToken[]> {
    return this.http.get<ApiToken[]>('/api/tokens')
  }

  create(token: NewApiToken): Observable<CreatedApiToken> {
    return this.http.post<CreatedApiToken>('/api/tokens', {
      label: token.label,
      scopes: token.scopes,
      ...(token.repositoryIds ? { repository_ids: token.repositoryIds } : {}),
      ...(token.currentPassword ? { current_password: token.currentPassword } : {}),
    })
  }

  revoke(id: string): Observable<void> {
    return this.http.delete<void>(apiPath`/api/tokens/${id}`)
  }
}
