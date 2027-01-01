import { afterEach, describe, expect, it, vi } from 'vitest';

const { get, post, deleteRequest, requestUse, responseUse } = vi.hoisted(() => ({
  get: vi.fn(),
  post: vi.fn(),
  deleteRequest: vi.fn(),
  requestUse: vi.fn(),
  responseUse: vi.fn(),
}));

vi.mock('axios', () => ({
  default: {
    create: vi.fn(() => ({
      get,
      post,
      delete: deleteRequest,
      interceptors: {
        request: { use: requestUse },
        response: { use: responseUse },
      },
    })),
  },
}));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
  vi.clearAllMocks();
  localStorage.clear();
});

describe('gateway API mock handling', () => {
  it('uses endpoint mock data without contacting the gateway when mock mode is enabled', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'true');
    const [{ fetchSessions }, { mockSessions }] = await Promise.all([
      import('./api'),
      import('./mock'),
    ]);

    const result = await fetchSessions();
    expect(result.source).toBe('mock');
    expect(result.offline).toBe(false);
    expect(result.payload.data.map((session) => session.session_id))
      .toEqual(mockSessions.data.map((session) => session.session_id));
    expect(result.payload.data.every((session) => session.key_lifetime_remaining > 0)).toBe(true);
    expect(get).not.toHaveBeenCalled();
  });

  it('returns the matching mock payload and marks the gateway offline after a network failure', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'false');
    get.mockRejectedValue({
      isAxiosError: true,
      code: 'ERR_NETWORK',
    });
    const [{ fetchDashboardSummary }, { mockDashboardSummary }] = await Promise.all([
      import('./api'),
      import('./mock'),
    ]);

    await expect(fetchDashboardSummary()).resolves.toEqual({
      payload: mockDashboardSummary,
      source: 'mock',
      offline: true,
    });
    expect(get).toHaveBeenCalledWith('/api/dashboard/summary');
  });

  it('sends a bearer token for protected endpoints', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'false');
    get.mockResolvedValue({ data: { status: 'success', data: [] } });
    const [{ fetchBlocklist }, { saveAuthSession }] = await Promise.all([
      import('./api'),
      import('./auth'),
    ]);

    const token = crypto.randomUUID();
    saveAuthSession(token, 10800);
    await fetchBlocklist();

    const calls = requestUse.mock.calls;
    const lastCall = calls[calls.length - 1];
    const onRequest = lastCall?.[0];
    expect(onRequest).toBeTypeOf('function');
    const requestConfig = onRequest({
      headers: { set: vi.fn() },
    });
    expect(requestConfig.headers.set).toHaveBeenCalledWith(
      'Authorization',
      `Bearer ${token}`,
    );
  });

  it('rotates a specific session through its authenticated gateway endpoint', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'false');
    post.mockResolvedValue({
      data: { status: 'success', message: 'Session key rotated.', rotated: ['session/1'] },
    });
    const { rotateSessionKey } = await import('./api');

    await rotateSessionKey('session/1');

    expect(post).toHaveBeenCalledWith(
      '/api/admin/rotate-keys/session%2F1',
      undefined,
    );
  });

  it('fetches encoded session and device details from their typed endpoints', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'false');
    get.mockResolvedValue({ data: { status: 'success', data: {} } });
    const { fetchDeviceDetails, fetchSessionDetails } = await import('./api');

    await fetchSessionDetails('session/1');
    await fetchDeviceDetails('device/1');

    expect(get).toHaveBeenNthCalledWith(1, '/api/dashboard/sessions/session%2F1');
    expect(get).toHaveBeenNthCalledWith(2, '/api/dashboard/devices/device%2F1');
  });

  it('returns only device key fingerprints and metadata in mock mode', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'true');
    const [{ fetchDeviceKeys }, { mockDeviceKeys }] = await Promise.all([
      import('./api'),
      import('./mock'),
    ]);

    const result = await fetchDeviceKeys();

    expect(result.payload).toEqual(mockDeviceKeys);
    expect(JSON.stringify(result.payload)).not.toMatch(/private.?key|session.?key/i);
    expect(get).not.toHaveBeenCalled();
  });

  it('uses the devices endpoint for safe key metadata in live mode', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'false');
    get.mockResolvedValue({
      data: {
        status: 'success',
        data: [{
          device_id: 'device-1',
          type: 'sensor',
          registered_at: '2026-09-05T14:00:00Z',
          last_seen: '2026-09-05T14:30:15Z',
          public_key_fingerprint: 'SHA-256: ab:cd:ef:01',
          private_key: 'must-not-be-returned',
          active_sessions: 2,
          status: 'online',
          is_blocked: false,
          rate_limit: 100,
        }],
      },
    });
    const { fetchDeviceKeys } = await import('./api');

    const result = await fetchDeviceKeys();

    expect(result.payload.data[0]).toEqual({
      device_id: 'device-1',
      fingerprint: 'SHA-256: ab:cd:ef:01',
      registered_at: '2026-09-05T14:00:00Z',
      last_seen: '2026-09-05T14:30:15Z',
      active_sessions: 2,
      status: 'online',
    });
    expect(JSON.stringify(result.payload)).not.toContain('must-not-be-returned');
  });

  it('clears the stored session and emits auth expiry when the gateway returns 401', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'false');
    await import('./api');
    const { AUTH_EXPIRED_EVENT, getAuthSession, saveAuthSession } = await import('./auth');

    saveAuthSession('test-token', 10800);
    const expired = vi.fn();
    window.addEventListener(AUTH_EXPIRED_EVENT, expired);
    const calls = responseUse.mock.calls;
    const lastCall = calls[calls.length - 1];
    const onResponseError = lastCall?.[1];
    expect(onResponseError).toBeTypeOf('function');
    if (typeof onResponseError !== 'function') throw new Error('Response error interceptor is missing');

    const unauthorized = { response: { status: 401 } };
    await expect(onResponseError(unauthorized)).rejects.toBe(unauthorized);

    expect(getAuthSession()).toBeNull();
    expect(expired).toHaveBeenCalledOnce();
    window.removeEventListener(AUTH_EXPIRED_EVENT, expired);
  });

  it('shows a friendly retry delay when the gateway returns 429', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'false');
    await import('./api');
    const calls = responseUse.mock.calls;
    const lastCall = calls[calls.length - 1];
    const onResponseError = lastCall?.[1];
    expect(onResponseError).toBeTypeOf('function');
    if (typeof onResponseError !== 'function') throw new Error('Response error interceptor is missing');

    await expect(onResponseError({
      response: { status: 429, headers: { 'retry-after': '30' } },
    })).rejects.toThrow('Too many requests. Please try again in 30 seconds.');
  });
});
