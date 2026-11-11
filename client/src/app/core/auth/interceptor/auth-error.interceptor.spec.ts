/*
!##########################################################################
! CRANE PLAN OF ACTION AND MILESTONE AUTOMATION TOOL (C-PAT) SOFTWARE
! Use is governed by the Open Source Academic Research License Agreement
! contained in the LICENSE.MD file, which is part of this software package.
! BY USING OR MODIFYING THIS SOFTWARE, YOU ARE AGREEING TO THE TERMS AND
! CONDITIONS OF THE LICENSE.
!##########################################################################
*/

import { Location } from '@angular/common';
import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { OidcSecurityService } from 'angular-auth-oidc-client';
import { MessageService } from 'primeng/api';
import { firstValueFrom, of } from 'rxjs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { authErrorInterceptor } from './auth-error.interceptor';

describe('authErrorInterceptor', () => {
  let http: HttpClient;
  let httpMock: HttpTestingController;
  let oidc: { forceRefreshSession: ReturnType<typeof vi.fn>; getAccessToken: ReturnType<typeof vi.fn>; authorize: ReturnType<typeof vi.fn> };
  let messageService: { add: ReturnType<typeof vi.fn> };

  const expired = { status: 401, statusText: 'Unauthorized' };
  const expiredBody = { detail: 'jwt expired' };

  beforeEach(() => {
    vi.useFakeTimers();
    // happy-dom has no window.confirm; the interceptor calls it after a failed refresh.
    vi.stubGlobal('confirm', vi.fn().mockReturnValue(false));

    oidc = {
      forceRefreshSession: vi.fn().mockReturnValue(of({ isAuthenticated: true })),
      getAccessToken: vi.fn().mockReturnValue(of('fresh-token')),
      authorize: vi.fn()
    };
    messageService = { add: vi.fn() };

    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([authErrorInterceptor])),
        provideHttpClientTesting(),
        { provide: OidcSecurityService, useValue: oidc },
        { provide: MessageService, useValue: messageService },
        { provide: Router, useValue: { navigate: vi.fn() } },
        { provide: Location, useValue: { path: () => '/poams' } }
      ]
    });

    http = TestBed.inject(HttpClient);
    httpMock = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpMock.verify();
    vi.runOnlyPendingTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  /** Settles to the error instead of rejecting, so a rejection during the refresh flush is not reported as unhandled. */
  function failureOf<T>(request: Promise<T>): Promise<any> {
    return request.then(
      () => {
        throw new Error('expected the request to fail');
      },
      (error) => error
    );
  }

  async function flushRefresh() {
    // Let the refresh promise and token lookup resolve before the retry is issued.
    await vi.advanceTimersByTimeAsync(0);
  }

  it('retries with the refreshed token after an expired-token 401', async () => {
    const result = firstValueFrom(http.get('/api/poams'));

    httpMock.expectOne('/api/poams').flush(expiredBody, expired);
    await flushRefresh();

    const retry = httpMock.expectOne('/api/poams');

    expect(retry.request.headers.get('Authorization')).toBe('Bearer fresh-token');
    retry.flush({ ok: true });

    await expect(result).resolves.toEqual({ ok: true });
    expect(oidc.authorize).not.toHaveBeenCalled();
  });

  it('passes an error from the retried request through without forcing a new login', async () => {
    const failure = failureOf(firstValueFrom(http.post('/api/poam', {})));

    httpMock.expectOne('/api/poam').flush(expiredBody, expired);
    await flushRefresh();
    httpMock.expectOne('/api/poam').flush({ detail: 'duplicate' }, { status: 409, statusText: 'Conflict' });

    expect(await failure).toMatchObject({ status: 409 });
    vi.runOnlyPendingTimers();
    expect(messageService.add).not.toHaveBeenCalled();
    expect(globalThis.confirm).not.toHaveBeenCalled();
    expect(oidc.authorize).not.toHaveBeenCalled();
  });

  it('asks the user to log in again exactly once when the refresh fails', async () => {
    oidc.forceRefreshSession.mockReturnValue(of({ isAuthenticated: false }));

    const failure = failureOf(firstValueFrom(http.post('/api/poam', {})));

    httpMock.expectOne('/api/poam').flush(expiredBody, expired);
    await flushRefresh();

    expect((await failure).message).toBe('Token refresh failed');
    vi.runOnlyPendingTimers();
    expect(messageService.add).toHaveBeenCalledTimes(1);
    expect(globalThis.confirm).toHaveBeenCalledTimes(1);
  });
});
