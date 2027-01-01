import axios, { type AxiosError, type AxiosResponse } from 'axios';
import type {
  AdminLoginRequest,
  AdminLoginResponse,
  BlocklistResponse,
  ChatRequest,
  ChatResponse,
  DashboardSummaryResponse,
  DataMode,
  DeviceDetailResponse,
  DeviceKeysResponse,
  DevicesResponse,
  HeatmapResponse,
  LogsResponse,
  ReportRequest,
  ReportResponse,
  RotateKeysResponse,
  SessionsResponse,
  SessionDetailResponse,
  ToggleMonitoringRequest,
  ToggleMonitoringResponse,
  TopologyResponse,
  UnblockIpResponse,
} from '../types';
import {
  clearAuthSession,
  emitAuthExpired,
  getAuthSession,
  hasStoredAuthToken,
} from './auth';
import {
  mockAdminLogin,
  mockBlocklist,
  mockChat,
  mockDashboardSummary,
  mockDeviceDetails,
  mockDeviceKeys,
  mockDevices,
  mockHeatmap,
  mockLogs,
  mockReport,
  mockRotateKeys,
  mockRotateSessionKey,
  createMockSessions,
  mockSessionDetails,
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
export const isMockMode = USE_MOCK;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function retryWait(value: unknown): string {
  if (typeof value !== 'string' && typeof value !== 'number') return 'a little while';

  const raw = String(value).trim();
  const seconds = Number(raw);
  const waitSeconds = Number.isFinite(seconds)
    ? Math.max(1, Math.ceil(seconds))
    : Math.max(1, Math.ceil((Date.parse(raw) - Date.now()) / 1000));
  if (!Number.isFinite(waitSeconds)) return 'a little while';

  const minutes = Math.floor(waitSeconds / 60);
  const remainder = waitSeconds % 60;
  const parts: string[] = [];
  if (minutes > 0) parts.push(`${minutes} minute${minutes === 1 ? '' : 's'}`);
  if (remainder > 0 || parts.length === 0) {
    parts.push(`${remainder} second${remainder === 1 ? '' : 's'}`);
  }
  return parts.join(' and ');
}

function rateLimitMessage(error: unknown): string | null {
  if (!isRecord(error) || !isRecord(error.response) || error.response.status !== 429) {
    return null;
  }
  const headers = isRecord(error.response.headers) ? error.response.headers : {};
  const retryAfter = headers['retry-after'] ?? headers['Retry-After'];
  return `Too many requests. Please try again in ${retryWait(retryAfter)}.`;
}

gatewayClient.interceptors.request.use((config) => {
  const hadToken = hasStoredAuthToken();
  const session = getAuthSession();
  if (hadToken && !session) emitAuthExpired();
  if (session && config.url !== '/api/admin/login') {
    config.headers.set('Authorization', `Bearer ${session.token}`);
  }
  return config;
});

gatewayClient.interceptors.response.use(
  (response) => response,
  (error: unknown) => {
    const limitedMessage = rateLimitMessage(error);
    if (limitedMessage) return Promise.reject(new Error(limitedMessage));
    if (
      typeof error === 'object'
      && error !== null
      && 'response' in error
      && error.response
      && typeof error.response === 'object'
      && 'status' in error.response
      && error.response.status === 401
    ) {
      clearAuthSession();
      emitAuthExpired();
    }
    return Promise.reject(error);
  },
);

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

export const fetchSessionDetails = (sessionId: string): Promise<GatewayResult<SessionDetailResponse>> =>
  request(
    () => gatewayClient.get<SessionDetailResponse>(
      `/api/dashboard/sessions/${encodeURIComponent(sessionId)}`,
    ),
    () => mockSessionDetails(sessionId),
  );

export const fetchDevices = (): Promise<GatewayResult<DevicesResponse>> =>
  request(
    () => gatewayClient.get<DevicesResponse>('/api/dashboard/devices'),
    () => mockDevices,
  );

export const fetchDeviceDetails = (deviceId: string): Promise<GatewayResult<DeviceDetailResponse>> =>
  request(
    () => gatewayClient.get<DeviceDetailResponse>(
      `/api/dashboard/devices/${encodeURIComponent(deviceId)}`,
    ),
    () => mockDeviceDetails(deviceId),
  );

function deviceKeyMetadata(response: DevicesResponse): DeviceKeysResponse {
  return {
    status: 'success',
    data: response.data.map((device) => ({
      device_id: device.device_id,
      fingerprint: device.public_key_fingerprint ?? null,
      registered_at: device.registered_at,
      last_seen: device.last_seen,
      active_sessions: device.active_sessions,
      status: device.status,
    })),
  };
}

export async function fetchDeviceKeys(): Promise<GatewayResult<DeviceKeysResponse>> {
  if (USE_MOCK) return mockResult(() => mockDeviceKeys);
  try {
    const response = await gatewayClient.get<DevicesResponse>('/api/dashboard/devices');
    return {
      payload: deviceKeyMetadata(response.data),
      source: 'live',
      offline: false,
    };
  } catch (error) {
    if (isNetworkFailure(error)) return mockResult(() => mockDeviceKeys, true);
    throw error;
  }
}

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

export const fetchBlocklist = (): Promise<GatewayResult<BlocklistResponse>> =>
  request(
    () => gatewayClient.get<BlocklistResponse>('/api/dashboard/blocklist'),
    () => mockBlocklist,
  );

export const unblockIp = (ip: string): Promise<GatewayResult<UnblockIpResponse>> =>
  request(
    () => gatewayClient.delete<UnblockIpResponse>(
      `/api/dashboard/blocklist/${encodeURIComponent(ip)}`,
    ),
    () => mockUnblockIp(ip),
  );

export const fetchLogs = (): Promise<GatewayResult<LogsResponse>> =>
  request(
    () => gatewayClient.get<LogsResponse>('/api/dashboard/logs'),
    () => mockLogs,
  );

export const generateReport = (
  body: ReportRequest,
): Promise<GatewayResult<ReportResponse>> =>
  request(
    () => gatewayClient.post<ReportResponse>('/api/dashboard/report', body),
    () => mockReport(body),
  );

export const sendChatQuery = (
  body: ChatRequest,
): Promise<GatewayResult<ChatResponse>> =>
  request(
    () => gatewayClient.post<ChatResponse>('/api/dashboard/chat', body),
    () => mockChat(body),
  );

export const adminLogin = (
  body: AdminLoginRequest,
): Promise<GatewayResult<AdminLoginResponse>> =>
  request(
    () => gatewayClient.post<AdminLoginResponse>('/api/admin/login', body),
    () => mockAdminLogin(body),
  );

export const rotateKeys = (): Promise<GatewayResult<RotateKeysResponse>> =>
  request(
    () => gatewayClient.post<RotateKeysResponse>(
      '/api/admin/rotate-keys',
      undefined,
    ),
    () => mockRotateKeys,
  );

export const rotateSessionKey = (sessionId: string): Promise<GatewayResult<RotateKeysResponse>> =>
  request(
    () => gatewayClient.post<RotateKeysResponse>(
      `/api/admin/rotate-keys/${encodeURIComponent(sessionId)}`,
      undefined,
    ),
    () => mockRotateSessionKey(sessionId),
  );

export const toggleMonitoring = (
  body: ToggleMonitoringRequest,
): Promise<GatewayResult<ToggleMonitoringResponse>> =>
  request(
    () => gatewayClient.post<ToggleMonitoringResponse>(
      '/api/admin/toggle-monitoring',
      body,
    ),
    () => mockToggleMonitoring(body),
  );

export const gatewayApi = {
  fetchDashboardSummary,
  fetchSessions,
  fetchSessionDetails,
  fetchDevices,
  fetchDeviceDetails,
  fetchDeviceKeys,
  fetchTopology,
  fetchHeatmap,
  fetchBlocklist,
  unblockIp,
  fetchLogs,
  generateReport,
  sendChatQuery,
  adminLogin,
  rotateKeys,
  rotateSessionKey,
  toggleMonitoring,
};
