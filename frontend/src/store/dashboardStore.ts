import { create } from 'zustand';
import { gatewayApi } from '../services/api';
import { mapGatewayDashboard } from '../services/dashboardMapper';
import { mockDashboardSnapshot } from '../mockData';
import type { DashboardSnapshot, DataMode } from '../types';

interface DashboardState {
  snapshot: DashboardSnapshot;
  loading: boolean;
  error: string | null;
  dataMode: DataMode;
  offline: boolean;
  fetchDashboard: () => Promise<void>;
}

export const useDashboardStore = create<DashboardState>((set) => ({
  snapshot: mockDashboardSnapshot,
  loading: false,
  error: null,
  dataMode: 'mock',
  offline: false,
  fetchDashboard: async () => {
    set({ loading: true, error: null });
    try {
      const [summary, sessions, devices, topology] = await Promise.all([
        gatewayApi.fetchDashboardSummary(),
        gatewayApi.fetchSessions(),
        gatewayApi.fetchDevices(),
        gatewayApi.fetchTopology(),
      ]);
      const responses = [summary, sessions, devices, topology];
      const offline = responses.some((result) => result.offline);
      set({
        snapshot: mapGatewayDashboard(
          summary.payload.data,
          sessions.payload.data,
          devices.payload.data,
          topology.payload.data,
          responses.every((result) => result.source === 'live'),
        ),
        dataMode: responses.some((result) => result.source === 'mock') ? 'mock' : 'live',
        offline,
        loading: false,
      });
    } catch (error) {
      set({
        error: error instanceof Error ? error.message : 'Gateway request failed.',
        loading: false,
      });
    }
  },
}));
