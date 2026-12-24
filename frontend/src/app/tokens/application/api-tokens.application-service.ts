import { Injectable, inject } from '@angular/core'
import { Observable } from 'rxjs'
import { ApiToken, CreatedApiToken, NewApiToken } from '../domain/api-token.entity'
import { API_TOKEN_PORT } from './api-token.port'

@Injectable({ providedIn: 'root' })
export class ApiTokensApplicationService {
  private readonly port = inject(API_TOKEN_PORT)

  list(): Observable<ApiToken[]> {
    return this.port.list()
  }

  create(token: NewApiToken): Observable<CreatedApiToken> {
    return this.port.create(token)
  }

  revoke(id: string): Observable<void> {
    return this.port.revoke(id)
  }
}
