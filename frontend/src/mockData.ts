import { mapGatewayDashboard } from './services/dashboardMapper';
import {
  mockDashboardSummary,
  mockDevices,
  mockSessions,
  mockTopology,
} from './services/mock';

export const mockDashboardSnapshot = mapGatewayDashboard(
  mockDashboardSummary.data,
  mockSessions.data,
  mockDevices.data,
  mockTopology.data,
  false,
);
