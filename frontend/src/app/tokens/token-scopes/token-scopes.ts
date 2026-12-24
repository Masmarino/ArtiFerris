import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core'
import { TranslocoPipe } from '@jsverse/transloco'
import { t } from '../../shared/i18n/translator'
import { TokenGrant } from '../domain/api-token.entity'
import { describeScope } from '../domain/token-scope'

/** What a token may do, as chips: its scopes, then the repositories it is limited to. */
@Component({
  selector: 'app-token-scopes',
  standalone: true,
  imports: [TranslocoPipe],
  template: `
    @for (scope of scopes(); track scope.value) {
      <span class="token-scopes__chip" [title]="scope.value">{{ scope.label }}</span>
    } @empty {
      <span class="token-scopes__chip">{{ 'tokens.scopes.legacy' | transloco }}</span>
    }
    @if (limitedTo(); as names) {
      <span class="token-scopes__limit">{{
        'tokens.scopes.limitedTo' | transloco: { names }
      }}</span>
    }
  `,
  styleUrl: './token-scopes.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class TokenScopes {
  readonly grant = input.required<TokenGrant>()

  protected readonly scopes = computed(() =>
    (this.grant().scopes ?? []).map((value) => ({ value, label: describeScope(value) })),
  )
  protected readonly limitedTo = computed(() =>
    this.grant()
      .repositories?.map(({ name }) => name ?? t('tokens.scopes.deletedRepository'))
      .join(', '),
  )
}
