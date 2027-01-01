import type {
  ActionEntry,
  AdminLoginRequest,
  AdminLoginResponse,
  BlocklistResponse,
  ChatRequest,
  ChatResponse,
  DashboardSummaryResponse,
  DeviceDetailResponse,
  DeviceKeysResponse,
  DevicesResponse,
  GatewayLogEntry,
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

const sessionId = 'sess_20260905_1430_a3f2';
const sessionTimes = (remainingSeconds: number, lifetimeSeconds: number) => {
  const now = Date.now();
  return {
    created_at: new Date(now - (lifetimeSeconds - remainingSeconds) * 1000).toISOString(),
    expires_at: new Date(now + remainingSeconds * 1000).toISOString(),
  };
};
const primarySessionTimes = sessionTimes(45, 300);
const secondarySessionTimes = sessionTimes(112, 300);
const mockLastSeen = (secondsAgo: number) =>
  new Date(Date.now() - secondsAgo * 1000).toISOString();

export const mockDashboardSummary: DashboardSummaryResponse = {
  status: 'success',
  data: {
    total_sessions: 423,
    active_sessions: 12,
    blocked_ips: 3,
    total_threats: 47,
    threats_by_label: { DOS: 21, BRUTE_FORCE: 14, PORT_SCAN: 12 },
    actions_taken: 23,
    avg_threat_score: 0.21,
    max_threat_score: 0.89,
    max_threat_session: sessionId,
    system_level: 'red',
    system_uptime: '23h 45m',
    ml_status: 'operational',
    entropy_status: 'connected',
  },
};

export const mockSessions: SessionsResponse = {
  status: 'success',
  data: [
    {
      session_id: sessionId,
      source: 'drone_001',
      source_type: 'drone',
      target: 'bs_002',
      target_type: 'base_station',
      ...primarySessionTimes,
      duration: 300,
      status: 'active',
      rotation_count: 3,
      key_lifetime_remaining: 45,
      current_threat_score: 0.78,
      level: 'red',
      attack_label: 'DOS',
      threat_history: [0.02, 0.05, 0.12, 0.78, 0.65],
    },
    {
      session_id: 'sess_20260905_1428_b4d1',
      source: 'laptop_003',
      source_type: 'laptop',
      target: 'bs_002',
      target_type: 'base_station',
      ...secondarySessionTimes,
      duration: 300,
      status: 'active',
      rotation_count: 1,
      key_lifetime_remaining: 112,
      current_threat_score: 0.02,
      level: 'green',
      attack_label: null,
      threat_history: [0.01, 0.02],
    },
  ],
};

export function createMockSessions(): SessionsResponse {
  return {
    ...mockSessions,
    data: mockSessions.data.map((session) => ({
      ...session,
      key_lifetime_remaining: Math.max(
        0,
        Math.ceil((Date.parse(session.expires_at) - Date.now()) / 1000),
      ),
    })),
  };
}

export function mockSessionDetails(id: string): SessionDetailResponse {
  const session = createMockSessions().data.find((item) => item.session_id === id);
  if (!session) throw new Error(`Session not found: ${id}`);
  return { status: 'success', data: session };
}

export const mockDevices: DevicesResponse = {
  status: 'success',
  data: [
    {
      device_id: 'drone_001',
      type: 'drone',
      registered_at: '2026-09-05T14:00:00Z',
      last_seen: mockLastSeen(10),
      public_key_fingerprint: 'SHA-256: 9d:4f:2c:81',
      active_sessions: 3,
      status: 'online',
      is_blocked: false,
      rate_limit: 100,
    },
    {
      device_id: 'bs_002',
      type: 'base_station',
      registered_at: '2026-09-05T14:05:00Z',
      last_seen: mockLastSeen(35),
      public_key_fingerprint: 'SHA-256: 3a:72:b1:06',
      active_sessions: 5,
      status: 'online',
      is_blocked: false,
      rate_limit: 100,
    },
    {
      device_id: 'laptop_003',
      type: 'laptop',
      registered_at: '2026-09-05T14:10:00Z',
      last_seen: mockLastSeen(80),
      public_key_fingerprint: 'SHA-256: c4:18:6e:2b',
      active_sessions: 0,
      status: 'offline',
      is_blocked: false,
      rate_limit: 50,
    },
  ],
};

export const mockDeviceKeys: DeviceKeysResponse = {
  status: 'success',
  data: mockDevices.data.map((device) => ({
    device_id: device.device_id,
    fingerprint: device.public_key_fingerprint ?? null,
    registered_at: device.registered_at,
    last_seen: device.last_seen,
    active_sessions: device.active_sessions,
    status: device.status,
  })),
};

export function mockDeviceDetails(id: string): DeviceDetailResponse {
  const device = mockDevices.data.find((item) => item.device_id === id);
  if (!device) throw new Error(`Device not found: ${id}`);
  return { status: 'success', data: device };
}

export const mockTopology: TopologyResponse = {
  status: 'success',
  data: {
    nodes: [
      { id: 'drone_001', type: 'drone', status: 'online', sessions: 3 },
      { id: 'bs_002', type: 'base_station', status: 'online', sessions: 5 },
      { id: 'laptop_003', type: 'laptop', status: 'offline', sessions: 0 },
    ],
    edges: [
      {
        source: 'drone_001',
        target: 'bs_002',
        session_id: sessionId,
        threat_score: 0.78,
        level: 'red',
        attack_label: 'DOS',
      },
      {
        source: 'laptop_003',
        target: 'bs_002',
        session_id: 'sess_20260905_1428_b4d1',
        threat_score: 0.02,
        level: 'green',
        attack_label: null,
      },
    ],
  },
};

export const mockActions: ActionEntry[] = [
  {
    id: 'mock-action-rate-limit',
    type: 'Rate limit',
    target: 'drone_001',
    severity: 'critical',
    status: 'complete',
    summary: 'Rate-limited DOS traffic from the RED threat session.',
  },
  {
    id: 'mock-action-key-rotation',
    type: 'Key rotation',
    target: sessionId,
    severity: 'high',
    status: 'complete',
    summary: 'Rotated the session key after the RED DOS detection.',
  },
  {
    id: 'mock-action-ip-block',
    type: 'IP block',
    target: '192.168.1.100',
    severity: 'critical',
    status: 'complete',
    summary: 'Blocked the DOS source address.',
  },
];

export const mockHeatmap: HeatmapResponse = {
  status: 'success',
  data: [
    { device_id: 'drone_001', x: 2, y: 3, avg_threat: 0.78 },
    { device_id: 'bs_002', x: 5, y: 5, avg_threat: 0.12 },
    { device_id: 'laptop_003', x: 1, y: 7, avg_threat: 0.02 },
  ],
};

export const mockBlocklist: BlocklistResponse = {
  status: 'success',
  data: [
    {
      ip: '192.168.1.100',
      reason: 'DOS detected',
      blocked_at: '2026-09-05T14:28:15Z',
      expires_at: '2026-09-05T16:28:15Z',
      session_id: sessionId,
      source_device: 'drone_001',
    },
  ],
};

export const mockUnblockIp = (ip: string): UnblockIpResponse => ({
  status: 'success',
  message: `IP ${ip} unblocked successfully`,
  ip,
});

export const mockLogs: LogsResponse = {
  status: 'success',
  data: [
    {
      id: 'log_001',
      timestamp: '2026-09-05T14:30:10Z',
      level: 'warning',
      message: 'Elevated traffic detected for drone_001',
      session_id: sessionId,
      device_id: 'drone_001',
      action_type: 'threat_detected',
    },
    {
      id: 'log_002',
      timestamp: '2026-09-05T14:28:15Z',
      level: 'critical',
      message: 'Source address added to blocklist',
      session_id: sessionId,
      device_id: 'drone_001',
      action_type: 'ip_blocked',
    },
  ] satisfies GatewayLogEntry[],
};

export const mockReport = (request: ReportRequest): ReportResponse => ({
  status: 'success',
  data: {
    text: `KAIROS ${request.type} report for ${request.session_id ?? request.time_range ?? 'current activity'}.`,
    json: {
      type: request.type,
      session_id: request.session_id,
      time_range: request.time_range,
      active_sessions: mockDashboardSummary.data.active_sessions,
      total_threats: mockDashboardSummary.data.total_threats,
    },
    type: request.type,
  },
});

export const mockChat = (request: ChatRequest): ChatResponse => ({
  status: 'success',
  data: {
    text: 'Device drone_001 has the highest threat score at 0.89 (RED).',
    intent: request.query.toLowerCase().includes('threat') ? 'THREAT_HIGHEST' : 'GENERAL_STATUS',
  },
});

export const MOCK_ADMIN_CREDENTIALS = {
  username: 'dev-admin',
  password: 'dev-only-password',
} as const;

export const mockAdminLogin = (request: AdminLoginRequest): AdminLoginResponse => {
  if (
    request.username !== MOCK_ADMIN_CREDENTIALS.username
    || request.password !== MOCK_ADMIN_CREDENTIALS.password
  ) {
    return { status: 'error', message: 'Invalid credentials' };
  }
  return {
    status: 'success',
    token: `mock.${Date.now().toString(36)}.${Math.random().toString(36).slice(2)}`,
    expires_in: 10800,
    user: request.username,
  };
};

export const mockRotateKeys: RotateKeysResponse = {
  status: 'success',
  message: 'Keys rotated for 2 sessions',
  rotated: mockSessions.data.map((session) => session.session_id),
};

export const mockRotateSessionKey = (sessionId: string): RotateKeysResponse => ({
  status: 'success',
  message: `Key rotated for session ${sessionId}`,
  rotated: [sessionId],
});

export const mockToggleMonitoring = (request: ToggleMonitoringRequest): ToggleMonitoringResponse => ({
  status: 'success',
  message: `Monitoring ${request.enabled ? 'enabled' : 'disabled'}`,
  enabled: request.enabled,
});
