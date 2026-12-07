import { afterEach, describe, expect, it, vi } from 'vitest';

const { get } = vi.hoisted(() => ({
  get: vi.fn(),
}));

vi.mock('axios', () => ({
  default: {
    create: vi.fn(() => ({ get })),
  },
}));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
  vi.clearAllMocks();
});

describe('gatewayApi', () => {
  it('uses mock data without contacting the gateway when mock mode is enabled', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'true');
    const [{ gatewayApi }, { mockDashboardSnapshot }] = await Promise.all([
      import('./api'),
      import('../mockData'),
    ]);

    await expect(gatewayApi.fetchDashboard()).resolves.toBe(mockDashboardSnapshot);
    expect(get).not.toHaveBeenCalled();
  });
});
