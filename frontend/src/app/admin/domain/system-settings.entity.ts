export interface SystemSettings {
  max_login_attempts: number
  login_attempt_window_seconds: number
  session_ttl_hours: number
  /** Hours between two scans of the same artifact, 0 when they are off. */
  rescan_interval_hours: number
  registration_enabled: boolean
  seo_indexing_enabled: boolean
  seo_indexing_blocked: boolean
  public_page_enabled: boolean
}
