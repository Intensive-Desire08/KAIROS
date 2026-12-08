import axios, { type AxiosError, type AxiosRequestConfig, type AxiosResponse } from 'axios';
import type {
  AdminLoginRequest,
  AdminLoginResponse,
  BlocklistResponse,
  ChatRequest,
  ChatResponse,
  DashboardSummaryResponse,
  DataMode,
  DevicesResponse,
  HeatmapResponse,
  LogsResponse,
  ReportRequest,
  ReportResponse,
  RotateKeysResponse,
  SessionsResponse,
  ToggleMonitoringRequest,
  ToggleMonitoringResponse,
  TopologyResponse,
  UnblockIpResponse,
} from '../types';
import {
  mockAdminLogin,
  mockBlocklist,
  mockChat,
  mockDashboardSummary,
  mockDevices,
  mockHeatmap,
  mockLogs,
  mockReport,
  mockRotateKeys,
  createMockSessions,
  mockToggleMonitoring,
  mockTopology,
  mockUnblockIp,
} from './mock';

export interface GatewayResult<T> {
  payload: T;
  source: DataMode;
  offline: boolean;
}

const gatewayClient = axios.create({
  baseURL: import.meta.env.VITE_GATEWAY_URL || 'http://localhost:3000',
  timeout: 5000,
});

const USE_MOCK = import.meta.env.VITE_USE_MOCK === 'true';
let authToken: string | null = null;

function isNetworkFailure(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false;
  const candidate = error as Partial<AxiosError>;
  const networkCodes = ['ERR_NETWORK', 'ECONNABORTED', 'ETIMEDOUT', 'ECONNREFUSED'];
  return candidate.isAxiosError === true
    && !candidate.response
    && typeof candidate.code === 'string'
    && networkCodes.includes(candidate.code);
}

function mockResult<T>(mock: () => T, offline = false): GatewayResult<T> {
  return { payload: mock(), source: 'mock', offline };
}

async function request<T>(
  send: () => Promise<AxiosResponse<T>>,
  mock: () => T,
): Promise<GatewayResult<T>> {
  if (USE_MOCK) return mockResult(mock);
  try {
    const response = await send();
    return { payload: response.data, source: 'live', offline: false };
  } catch (error) {
    if (isNetworkFailure(error)) return mockResult(mock, true);
    throw error;
  }
}

function authConfig(): AxiosRequestConfig {
  return { headers: { Authorization: `Bearer ${authToken ?? 'stub-token'}` } };
}

export const fetchDashboardSummary = (): Promise<GatewayResult<DashboardSummaryResponse>> =>
  request(
    () => gatewayClient.get<DashboardSummaryResponse>('/api/dashboard/summary'),
    () => mockDashboardSummary,
  );

export const fetchSessions = (): Promise<GatewayResult<SessionsResponse>> =>
  request(
    () => gatewayClient.get<SessionsResponse>('/api/dashboard/sessions'),
    createMockSessions,
  );

export const fetchDevices = (): Promise<GatewayResult<DevicesResponse>> =>
  request(
    () => gatewayClient.get<DevicesResponse>('/api/dashboard/devices'),
    () => mockDevices,
  );

export const fetchTopology = (): Promise<GatewayResult<TopologyResponse>> =>
  request(
    () => gatewayClient.get<TopologyResponse>('/api/dashboard/topology'),
    () => mockTopology,
  );

export const fetchHeatmap = (): Promise<GatewayResult<HeatmapResponse>> =>
  request(
    () => gatewayClient.get<HeatmapResponse>('/api/dashboard/heatmap'),
    () => mockHeatmap,
  );

export const fetchBlocklist = (token?: string): Promise<GatewayResult<BlocklistResponse>> => {
  if (token) authToken = token;
  return request(
    () => gatewayClient.get<BlocklistResponse>('/api/dashboard/blocklist', authConfig()),
    () => mockBlocklist,
  );
};

export const unblockIp = (ip: string, token?: string): Promise<GatewayResult<UnblockIpResponse>> => {
  if (token) authToken = token;
  return request(
    () => gatewayClient.delete<UnblockIpResponse>(
      `/api/dashboard/blocklist/${encodeURIComponent(ip)}`,
      authConfig(),
    ),
    () => mockUnblockIp(ip),
  );
};

export const fetchLogs = (token?: string): Promise<GatewayResult<LogsResponse>> => {
  if (token) authToken = token;
  return request(
    () => gatewayClient.get<LogsResponse>('/api/dashboard/logs', authConfig()),
    () => mockLogs,
  );
};

export const generateReport = (
  body: ReportRequest,
  token?: string,
): Promise<GatewayResult<ReportResponse>> => {
  if (token) authToken = token;
  return request(
    () => gatewayClient.post<ReportResponse>('/api/dashboard/report', body, authConfig()),
    () => mockReport(body),
  );
};

export const sendChatQuery = (
  body: ChatRequest,
  token?: string,
): Promise<GatewayResult<ChatResponse>> => {
  if (token) authToken = token;
  return request(
    () => gatewayClient.post<ChatResponse>('/api/dashboard/chat', body, authConfig()),
    () => mockChat(body),
  );
};

export const adminLogin = (
  body: AdminLoginRequest,
): Promise<GatewayResult<AdminLoginResponse>> =>
  request(
    () => gatewayClient.post<AdminLoginResponse>('/api/admin/login', body),
    () => mockAdminLogin(body),
  ).then((result) => {
    if (result.payload.status === 'success') authToken = result.payload.token;
    return result;
  });

export const rotateKeys = (token?: string): Promise<GatewayResult<RotateKeysResponse>> => {
  if (token) authToken = token;
  return request(
    () => gatewayClient.post<RotateKeysResponse>(
      '/api/admin/rotate-keys',
      undefined,
      authConfig(),
    ),
    () => mockRotateKeys,
  );
};

export const toggleMonitoring = (
  body: ToggleMonitoringRequest,
  token?: string,
): Promise<GatewayResult<ToggleMonitoringResponse>> => {
  if (token) authToken = token;
  return request(
    () => gatewayClient.post<ToggleMonitoringResponse>(
      '/api/admin/toggle-monitoring',
      body,
      authConfig(),
    ),
    () => mockToggleMonitoring(body),
  );
};

export const gatewayApi = {
  fetchDashboardSummary,
  fetchSessions,
  fetchDevices,
  fetchTopology,
  fetchHeatmap,
  fetchBlocklist,
  unblockIp,
  fetchLogs,
  generateReport,
  sendChatQuery,
  adminLogin,
  rotateKeys,
  toggleMonitoring,
};
