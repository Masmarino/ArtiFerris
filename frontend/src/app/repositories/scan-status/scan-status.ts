import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core'
import { t } from '../../shared/i18n/translator'
import { ScanState, VulnerabilitySummary } from '../domain/repository.entity'
import { VulnerabilitySummaryBadge } from '../vulnerability-summary/vulnerability-summary'

/**
 * Where the scan of a version or a tag stands, next to the counts of its last result if there is
 * one. Without a result no count is shown: a zero would read as "no vulnerability".
 */
@Component({
  selector: 'app-scan-status',
  imports: [VulnerabilitySummaryBadge],
  template: `
    @if (label(); as label) {
      @if (reason(); as reason) {
        <span
          class="scan-status gbt-tooltip-trigger"
          [class.scan-status--failed]="failed()"
          tabindex="0"
          role="note"
          [attr.aria-label]="label + ' : ' + reason"
        >
          {{ label }}
          <span class="gbt-tooltip" aria-hidden="true">{{ reason }}</span>
        </span>
      } @else {
        <span class="scan-status">{{ label }}</span>
      }
    }
    @if (summary(); as summary) {
      <app-vulnerability-summary [summary]="summary" />
    }
  `,
  styleUrl: './scan-status.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ScanStatusBadge {
  readonly scan = input.required<ScanState>()
  readonly summary = input<VulnerabilitySummary | null>(null)

  private readonly unsupported = computed(() => this.scan().failure_reason === 'unsupported')

  readonly failed = computed(() => this.scan().status === 'failed' && !this.unsupported())

  readonly label = computed(() => {
    const { status } = this.scan()
    if (status === 'scanned') {
      return null
    }
    return t(`package.scanState.${this.unsupported() ? 'unsupported' : status}`)
  })

  readonly reason = computed(() => {
    const { failure_reason } = this.scan()
    return failure_reason ? t(`package.scanState.reasons.${failure_reason}`) : null
  })
}
