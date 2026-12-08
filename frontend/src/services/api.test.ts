import { afterEach, describe, expect, it, vi } from 'vitest';

const { get, post, deleteRequest } = vi.hoisted(() => ({
  get: vi.fn(),
  post: vi.fn(),
  deleteRequest: vi.fn(),
}));

vi.mock('axios', () => ({
  default: {
    create: vi.fn(() => ({ get, post, delete: deleteRequest })),
  },
}));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
  vi.clearAllMocks();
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
    const { fetchBlocklist } = await import('./api');

    await fetchBlocklist('test-jwt');

    expect(get).toHaveBeenCalledWith('/api/dashboard/blocklist', {
      headers: { Authorization: 'Bearer test-jwt' },
    });
  });
});
