import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core'
import { formatLocalizedDate } from '../../shared/i18n/localized-date'
import { t } from '../../shared/i18n/translator'

const NEW_FOR_MS = 14 * 24 * 60 * 60 * 1000

/** Marks a vulnerability that earlier scans of the same artifact did not report, for two weeks. */
@Component({
  selector: 'app-new-finding-badge',
  template: `
    @if (hint(); as hint) {
      <span
        class="new-finding gbt-tooltip-trigger"
        tabindex="0"
        role="note"
        [attr.aria-label]="label() + ' : ' + hint"
      >
        {{ label() }}
        <span class="gbt-tooltip" aria-hidden="true">{{ hint }}</span>
      </span>
    }
  `,
  styles: `
    .new-finding {
      margin-left: 0.5rem;
      padding: 0.0625rem 0.375rem;
      background: var(--color-error-bg);
      color: var(--color-error-text);
      border-radius: var(--gbt-radius-badge, 3px);
      font-size: 0.6875rem;
      font-weight: 600;
    }
  `,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NewFindingBadge {
  /** `null` when the first scan already reported it. */
  readonly discoveredAt = input<string | null>(null)

  readonly label = computed(() => t('package.scanState.new'))

  readonly hint = computed(() => {
    const date = this.discoveredAt()
    return date && Date.now() - Date.parse(date) < NEW_FOR_MS
      ? t('package.scanState.newHint', { date: formatLocalizedDate(date) })
      : null
  })
}
