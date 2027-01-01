import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockDashboardSummary, mockDevices, mockHeatmap, mockSessions, mockTopology } from '../services/mock';
import { gatewayApi, type GatewayResult } from '../services/api';
import { saveAuthSession } from '../services/auth';
import { useDashboardStore } from './dashboardStore';
import type {
  DashboardSummaryResponse,
  DevicesResponse,
  HeatmapResponse,
  LogsResponse,
  SessionsResponse,
  TopologyResponse,
} from '../types';

function live<T>(payload: T): GatewayResult<T> {
  return { payload, source: 'live', offline: false };
}

afterEach(() => {
  vi.restoreAllMocks();
  localStorage.clear();
});

describe('dashboard action log loading', () => {
  it('uses authenticated gateway logs to populate no more than 100 action entries', async () => {
    const logs: LogsResponse = {
      status: 'success',
      data: Array.from({ length: 105 }, (_, index) => ({
        id: `log-${index}`,
        timestamp: '2026-09-05T14:30:10Z',
        level: 'warning',
        message: 'A gateway action occurred.',
        device_id: `device-${index}`,
        action_type: 'rate_limited',
      })),
    };
    vi.spyOn(gatewayApi, 'fetchDashboardSummary')
      .mockResolvedValue(live<DashboardSummaryResponse>(mockDashboardSummary));
    vi.spyOn(gatewayApi, 'fetchSessions')
      .mockResolvedValue(live<SessionsResponse>(mockSessions));
    vi.spyOn(gatewayApi, 'fetchDevices')
      .mockResolvedValue(live<DevicesResponse>(mockDevices));
    vi.spyOn(gatewayApi, 'fetchTopology')
      .mockResolvedValue(live<TopologyResponse>(mockTopology));
    vi.spyOn(gatewayApi, 'fetchHeatmap')
      .mockResolvedValue(live<HeatmapResponse>(mockHeatmap));
    const fetchLogs = vi.spyOn(gatewayApi, 'fetchLogs').mockResolvedValue(live(logs));
    saveAuthSession('test-token', 10800);

    await useDashboardStore.getState().fetchDashboard();

    expect(fetchLogs).toHaveBeenCalledOnce();
    expect(useDashboardStore.getState().snapshot.actions).toHaveLength(100);
    expect(useDashboardStore.getState().snapshot.actions[0]?.id).toBe('log-0');
  });
});
