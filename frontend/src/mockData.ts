import { mapGatewayDashboard } from './services/dashboardMapper';
import {
  mockDashboardSummary,
  mockActions,
  mockDevices,
  mockHeatmap,
  mockSessions,
  mockTopology,
} from './services/mock';

export const mockDashboardSnapshot = mapGatewayDashboard(
  mockDashboardSummary.data,
  mockSessions.data,
  mockDevices.data,
  mockTopology.data,
  mockHeatmap.data,
  false,
  mockActions,
);
