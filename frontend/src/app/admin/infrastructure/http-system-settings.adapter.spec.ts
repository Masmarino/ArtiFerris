import { TestBed } from '@angular/core/testing'
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing'
import { provideHttpClient } from '@angular/common/http'
import { HttpSystemSettingsAdapter } from './http-system-settings.adapter'

describe('HttpSystemSettingsAdapter', () => {
  function setup() {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), HttpSystemSettingsAdapter],
    })
    return {
      adapter: TestBed.inject(HttpSystemSettingsAdapter),
      httpMock: TestBed.inject(HttpTestingController),
    }
  }

  it('fetches the current settings', () => {
    const { adapter, httpMock } = setup()

    adapter.get().subscribe((settings) => {
      expect(settings.max_login_attempts).toBe(10)
      expect(settings.seo_indexing_enabled).toBe(true)
    })
    httpMock.expectOne('/api/admin/settings').flush({
      max_login_attempts: 10,
      login_attempt_window_seconds: 300,
      session_ttl_hours: 12,
      rescan_interval_hours: 24,
      registration_enabled: true,
      seo_indexing_enabled: true,
      seo_indexing_blocked: false,
      public_page_enabled: true,
    })
  })

  it('sends an update as a PUT request', () => {
    const { adapter, httpMock } = setup()

    adapter
      .update({
        max_login_attempts: 5,
        login_attempt_window_seconds: 60,
        session_ttl_hours: 1,
        rescan_interval_hours: 24,
        registration_enabled: false,
        seo_indexing_enabled: true,
        seo_indexing_blocked: false,
        public_page_enabled: true,
      })
      .subscribe()
    const req = httpMock.expectOne('/api/admin/settings')
    expect(req.request.method).toBe('PUT')
    expect(req.request.body).toEqual({
      max_login_attempts: 5,
      login_attempt_window_seconds: 60,
      session_ttl_hours: 1,
      rescan_interval_hours: 24,
      registration_enabled: false,
      seo_indexing_enabled: true,
      seo_indexing_blocked: false,
      public_page_enabled: true,
    })
    req.flush(null)
  })
})
