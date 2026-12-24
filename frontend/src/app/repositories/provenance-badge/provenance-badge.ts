import { ChangeDetectionStrategy, Component } from '@angular/core'
import { TranslocoPipe } from '@jsverse/transloco'

/** Marks an npm version published with a provenance, whose signature the server does not verify. */
@Component({
  selector: 'app-provenance-badge',
  imports: [TranslocoPipe],
  template: `
    <span
      class="provenance-badge gbt-tooltip-trigger"
      tabindex="0"
      role="note"
      [attr.aria-label]="
        ('package.provenance.unverified' | transloco) +
        ' : ' +
        ('package.provenance.unverifiedHint' | transloco)
      "
    >
      {{ 'package.provenance.unverified' | transloco }}
      <span class="gbt-tooltip" aria-hidden="true">{{
        'package.provenance.unverifiedHint' | transloco
      }}</span>
    </span>
  `,
  styleUrl: './provenance-badge.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ProvenanceBadge {}
