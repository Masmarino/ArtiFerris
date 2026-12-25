import { Observable, of, throwError } from 'rxjs'
import { ScanReport } from './repository.entity'
import { followScan, scanResult } from './scan'
import { NOT_SCANNED, SCANNED, scanState } from './scan.fixtures'

type Report = ScanReport<{ scanned_at: string }>

describe('followScan', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())

  function follow(first: Report, reads: (() => Observable<Report>)[]) {
    const read = vi.fn(() => reads.shift()!())
    const seen: string[] = []
    let completed = false
    followScan(of(first), read).subscribe({
      next: (report) => seen.push(report.status),
      complete: () => (completed = true),
    })
    return { read, seen, isCompleted: () => completed }
  }

  it('does not poll a scan that is not running', () => {
    for (const state of [NOT_SCANNED, SCANNED, scanState('failed')]) {
      const { read, seen, isCompleted } = follow(state, [])
      vi.advanceTimersByTime(60_000)
      expect(read).not.toHaveBeenCalled()
      expect(seen).toEqual([state.status])
      expect(isCompleted()).toBe(true)
    }
  })

  it('polls until the scan is over', () => {
    const { seen, isCompleted } = follow(scanState('pending'), [
      () => of(scanState('scanning')),
      () => of(SCANNED),
    ])

    vi.advanceTimersByTime(3_000)
    expect(seen).toEqual(['pending', 'scanning'])
    vi.advanceTimersByTime(4_500)
    expect(seen).toEqual(['pending', 'scanning', 'scanned'])
    expect(isCompleted()).toBe(true)
  })

  it('slows down to one read every 30 seconds', () => {
    const { read } = follow(
      scanState('pending'),
      Array.from({ length: 100 }, () => () => of(scanState('pending'))),
    )
    vi.advanceTimersByTime(10 * 60_000)
    const calls = read.mock.calls.length
    vi.advanceTimersByTime(60_000)

    expect(read.mock.calls.length - calls).toBe(2)
  })

  it('survives a failed read', () => {
    const { seen } = follow(scanState('scanning'), [
      () => throwError(() => new Error('down')),
      () => of(SCANNED),
    ])
    vi.advanceTimersByTime(10_000)

    expect(seen).toEqual(['scanning', 'scanning', 'scanned'])
  })
})

describe('scanResult', () => {
  it('is null as long as no scan has ended well', () => {
    const report = (extra: Partial<Report>): Report => ({ ...scanState('scanning'), ...extra })

    expect(scanResult(null)).toBeNull()
    expect(scanResult(report({}))).toBeNull()
    expect(scanResult(report({ scanned_at: '2026-09-02T00:00:00Z' }))).not.toBeNull()
  })
})
