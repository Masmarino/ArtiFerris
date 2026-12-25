import type { ScanState, ScanStatus, ScanSummary } from './repository.entity'

export function scanState(status: ScanStatus, overrides: Partial<ScanState> = {}): ScanState {
  const requested = status !== 'not_scanned'
  const started = requested && status !== 'pending'
  return {
    status,
    requested_at: requested ? '2026-09-02T00:00:00Z' : null,
    started_at: started ? '2026-09-02T00:00:01Z' : null,
    finished_at: started && status !== 'scanning' ? '2026-09-02T00:00:09Z' : null,
    failure_reason: status === 'failed' ? 'registry_unavailable' : null,
    ...overrides,
  }
}

export const NOT_SCANNED = scanState('not_scanned')
export const SCANNED = scanState('scanned')

/** A version or a tag nobody asked to scan. */
export const UNSCANNED: ScanSummary = { scan: NOT_SCANNED, vulnerability_summary: null }
