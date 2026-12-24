import { t } from '../../shared/i18n/translator'
import { TranslocoPipe } from '@jsverse/transloco'
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  signal,
} from '@angular/core'
import { LocalizedDatePipe } from '../../shared/i18n/localized-date'
import { Button } from '@masmarino/gabarit/button'
import { Card } from '@masmarino/gabarit/card'
import { EmptyState } from '@masmarino/gabarit/empty-state'
import { Tooltip } from '@masmarino/gabarit/tooltip'
import { AdminApiTokensService } from '../application/admin-api-tokens.service'
import { ADMIN_TOKEN_PAGE_LIMIT, AdminApiToken } from '../domain/admin-api-token.entity'
import { TokenScopes } from '../../tokens/token-scopes/token-scopes'
import { ConfirmService } from '../../shared/confirm.service'
import { ToastService } from '../../shared/toast.service'

@Component({
  selector: 'app-api-tokens-admin',
  standalone: true,
  imports: [TranslocoPipe, Button, Card, LocalizedDatePipe, EmptyState, TokenScopes, Tooltip],
  templateUrl: './api-tokens.html',
  styleUrl: './api-tokens.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ApiTokensAdmin {
  private readonly tokensService = inject(AdminApiTokensService)
  private readonly confirmService = inject(ConfirmService)
  private readonly toastService = inject(ToastService)

  readonly organizationId = input<string | undefined>(undefined)

  private readonly tokens = signal<AdminApiToken[]>([])
  readonly loadFailed = signal(false)

  readonly activeTokens = computed(() => this.tokens().filter((t) => !t.revoked_at))
  readonly revokedTokens = computed(() => this.tokens().filter((t) => t.revoked_at))
  readonly pageLimit = ADMIN_TOKEN_PAGE_LIMIT
  readonly listTruncated = computed(() => this.tokens().length >= ADMIN_TOKEN_PAGE_LIMIT)

  // effect, not ngOnInit: this component is reused across organizations.
  constructor() {
    effect(() => {
      this.organizationId()
      this.tokens.set([])
      this.reload()
    })
  }

  private reload(): void {
    const organizationId = this.organizationId()
    const stillCurrent = () => this.organizationId() === organizationId
    this.loadFailed.set(false)
    this.tokensService.list(organizationId).subscribe({
      next: (tokens) => {
        if (stillCurrent()) {
          this.tokens.set(tokens)
        }
      },
      error: () => {
        if (stillCurrent()) {
          this.loadFailed.set(true)
        }
      },
    })
  }

  async revoke(token: AdminApiToken): Promise<void> {
    const confirmed = await this.confirmService.ask({
      heading: t('admin.apiTokens.revokeHeading'),
      message: t('admin.apiTokens.revokeMessage', { label: token.label, username: token.username }),
      confirmLabel: t('admin.apiTokens.revoke'),
      danger: true,
    })
    if (!confirmed) return
    this.tokensService.revoke(token.id).subscribe({
      next: () => {
        this.reload()
        this.toastService.success(t('admin.apiTokens.revoked', { label: token.label }))
      },
      error: () =>
        this.toastService.error(t('admin.apiTokens.errors.revokeFailed', { label: token.label })),
    })
  }
}
