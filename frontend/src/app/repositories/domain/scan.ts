import { EMPTY, Observable, catchError, expand, of, switchMap, timer } from 'rxjs'
import { ScanReport, ScanState } from './repository.entity'

const FIRST_POLL_MS = 3_000
const SLOWEST_POLL_MS = 30_000

export function isScanRunning(scan: ScanState | null): boolean {
  return scan?.status === 'pending' || scan?.status === 'scanning'
}

/** The last result a report carries, whatever the state of the scan that may be replacing it. */
export function scanResult<R extends { scanned_at: string }>(report: ScanReport<R> | null) {
  return report?.scanned_at ? (report as ScanState & R) : null
}

/**
 * Emits `first`, then reads the scan again until it is over, less and less often: a scan can wait
 * a long time behind others. A failed read keeps the last known state and tries again.
 */
export function followScan<R>(
  first: Observable<ScanReport<R>>,
  read: () => Observable<ScanReport<R>>,
): Observable<ScanReport<R>> {
  return first.pipe(
    expand((report, index) =>
      isScanRunning(report)
        ? timer(Math.min(FIRST_POLL_MS * 1.5 ** index, SLOWEST_POLL_MS)).pipe(
            switchMap(() => read().pipe(catchError(() => of(report)))),
          )
        : EMPTY,
    ),
  )
}
