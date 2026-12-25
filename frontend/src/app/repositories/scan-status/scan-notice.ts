import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core'
import { formatLocalizedDate } from '../../shared/i18n/localized-date'
import { t } from '../../shared/i18n/translator'
import { ScanState } from '../domain/repository.entity'

/** Says in a sentence what a scan that did not end well, or has not ended yet, is doing. */
@Component({
  selector: 'app-scan-notice',
  template: `
    @if (message(); as message) {
      <p class="scan-notice" role="status">
        {{ message }}
        @if (hasResult()) {
          {{ previousResult() }}
        }
      </p>
    }
  `,
  styles: `
    .scan-notice {
      margin: 0 0 0.75rem;
      color: var(--text-secondary);
      font-size: 0.875rem;
    }
  `,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ScanNotice {
  readonly scan = input.required<ScanState>()
  /** An earlier result is displayed under the notice. */
  readonly hasResult = input(false)

  readonly message = computed(() => {
    const scan = this.scan()
    switch (scan.status) {
      case 'pending':
        return t('package.scanState.notice.pending', { date: this.format(scan.requested_at) })
      case 'scanning':
        return t('package.scanState.notice.scanning', { date: this.format(scan.started_at) })
      case 'failed': {
        const reason = t(`package.scanState.reasons.${scan.failure_reason ?? 'scanner_error'}`)
        return scan.failure_reason === 'unsupported'
          ? reason
          : t('package.scanState.notice.failed', { date: this.format(scan.finished_at), reason })
      }
      default:
        return null
    }
  })

  readonly previousResult = computed(() => t('package.scanState.notice.previousResult'))

  private format(date: string | null): string {
    return date ? formatLocalizedDate(date, 'short') : ''
  }
}
