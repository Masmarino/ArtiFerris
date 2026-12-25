import { TestBed } from '@angular/core/testing'
import { ScanState, VulnerabilitySummary } from '../domain/repository.entity'
import { NOT_SCANNED, SCANNED, scanState } from '../domain/scan.fixtures'
import { ScanStatusBadge } from './scan-status'

const COUNTS = { critical: 1, high: 0, medium: 0, low: 0 }

function render(scan: ScanState, summary: VulnerabilitySummary | null = null): HTMLElement {
  const fixture = TestBed.createComponent(ScanStatusBadge)
  fixture.componentRef.setInput('scan', scan)
  fixture.componentRef.setInput('summary', summary)
  fixture.detectChanges()
  return fixture.nativeElement
}

const counts = (element: HTMLElement) => element.querySelectorAll('.vuln-summary__circle').length
const badge = (element: HTMLElement) => element.querySelector('.scan-status')

describe('ScanStatusBadge', () => {
  it.each([
    [NOT_SCANNED, 'Non analysé'],
    [scanState('pending'), 'En attente'],
    [scanState('scanning'), 'Analyse en cours'],
    [scanState('failed'), "Échec de l'analyse"],
    [scanState('failed', { failure_reason: 'unsupported' }), 'Non analysable'],
  ])('names the state and shows no count without a result', (scan, label) => {
    const element = render(scan)

    expect(badge(element)?.textContent).toContain(label)
    expect(counts(element)).toBe(0)
  })

  it('shows only the counts once scanned', () => {
    const element = render(SCANNED, COUNTS)

    expect(badge(element)).toBeNull()
    expect(counts(element)).toBe(4)
  })

  it('keeps the previous counts next to the state of a rescan', () => {
    const element = render(scanState('scanning'), COUNTS)

    expect(badge(element)?.textContent).toContain('Analyse en cours')
    expect(counts(element)).toBe(4)
  })

  it('gives the reason of a failure to the keyboard and to screen readers', () => {
    const failed = badge(render(scanState('failed', { failure_reason: 'timed_out' })))

    expect(failed?.getAttribute('tabindex')).toBe('0')
    expect(failed?.getAttribute('aria-label')).toBe(
      "Échec de l'analyse : l'analyse a dépassé le temps prévu.",
    )
  })
})
