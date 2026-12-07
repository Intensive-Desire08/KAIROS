import type { ReactNode } from 'react';

export type ThreatLevel = 'green' | 'yellow' | 'orange' | 'red';
export type DataMode = 'live' | 'mock';

export interface ApiSuccess<T> {
  status: 'success';
  data: T;
}

export interface DashboardSummaryData {
  total_sessions: number;
  active_sessions: number;
  blocked_ips: number;
  total_threats: number;
  threats_by_label: Record<string, number>;
  actions_taken: number;
  avg_threat_score: number;
  max_threat_score: number;
  max_threat_session: string;
  system_level: ThreatLevel;
  system_uptime: string;
  ml_status: string;
  entropy_status: string;
}
export type DashboardSummaryResponse = ApiSuccess<DashboardSummaryData>;

export interface GatewaySession {
  session_id: string;
  source: string;
  source_type: string;
  target: string;
  target_type: string;
  created_at: string;
  expires_at: string;
  duration: number;
  status: string;
  rotation_count: number;
  key_lifetime_remaining: number;
  current_threat_score: number;
  level: ThreatLevel;
  attack_label: string | null;
  threat_history: number[];
}
export type SessionsResponse = ApiSuccess<GatewaySession[]>;

export interface GatewayDevice {
  device_id: string;
  type: string;
  registered_at: string;
  last_seen: string;
  active_sessions: number;
  status: 'online' | 'offline' | string;
  is_blocked: boolean;
  rate_limit: number;
}
export type DevicesResponse = ApiSuccess<GatewayDevice[]>;

export interface TopologyNode {
  id: string;
  type: string;
  status: string;
  sessions: number;
}

export interface TopologyEdge {
  source: string;
  target: string;
  session_id: string;
  threat_score: number;
  level: ThreatLevel;
  attack_label: string | null;
}

export type TopologyResponse = ApiSuccess<{
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}>;

export interface HeatmapPoint {
  device_id: string;
  x: number;
  y: number;
  avg_threat: number;
}
export type HeatmapResponse = ApiSuccess<HeatmapPoint[]>;

export interface BlocklistEntry {
  ip: string;
  reason: string;
  blocked_at: string;
  expires_at: string;
  session_id: string;
  source_device: string;
}
export type BlocklistResponse = ApiSuccess<BlocklistEntry[]>;

export interface UnblockIpResponse {
  status: 'success';
  message: string;
  ip: string;
}

export interface GatewayLogEntry {
  id: string;
  timestamp: string;
  level: string;
  message: string;
  session_id?: string;
  device_id?: string;
  action_type?: string;
}
export type LogsResponse = ApiSuccess<GatewayLogEntry[]>;

export type ReportType = 'session' | 'incident' | 'daily';
export interface ReportRequest {
  type: ReportType;
  session_id?: string;
  time_range?: string;
}
export interface ReportResponseData {
  text: string;
  json: Record<string, unknown>;
  type: ReportType;
}
export type ReportResponse = ApiSuccess<ReportResponseData>;

export interface ChatRequest {
  query: string;
}
export interface ChatResponseData {
  text: string;
  intent: string;
}
export type ChatResponse = ApiSuccess<ChatResponseData>;

export interface AdminLoginRequest {
  username: string;
  password: string;
}
export interface AdminLoginResponse {
  status: 'success';
  token: string;
  expires_in: number;
  user: string;
}

export interface RotateKeysResponse {
  status: 'success';
  message: string;
  rotated: string[];
}

export interface ToggleMonitoringRequest {
  enabled: boolean;
}
export interface ToggleMonitoringResponse {
  status: 'success';
  message: string;
  enabled: boolean;
}

export interface ThreatPoint {
  time: string;
  score: number;
  events: number;
}

export interface ThreatEvent {
  id: string;
  type: string;
  level: ThreatLevel;
  source: string;
  target: string;
  score: number;
  confidence?: number;
  timestamp: string;
  description: string;
}

export interface SessionEntry {
  sessionId: string;
  source: string;
  target: string;
  status: string;
  duration: number;
  rotationCount: number;
  keyLifetimeRemaining: number;
  threatScore: number;
}

export interface DeviceHealth {
  id: string;
  name: string;
  type: string;
  status: string;
  activeSessions: number;
  lastSeen: string;
  isBlocked: boolean;
  rateLimit: number;
}

export interface ActionEntry {
  id: string;
  type: string;
  target: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: 'queued' | 'executing' | 'complete';
  summary: string;
}

export interface GatewayStatus {
  status: 'ok' | 'degraded' | 'unhealthy';
  timestamp: number;
  gatewayOnline: boolean;
  mlStatus: string;
  entropyStatus: string;
}

export interface DashboardSnapshot {
  summary: DashboardSummaryData;
  status: GatewayStatus;
  threatHistory: ThreatPoint[];
  events: ThreatEvent[];
  sessions: SessionEntry[];
  devices: DeviceHealth[];
  actions: ActionEntry[];
  topology: { id: string; x: number; y: number; label: string; type: 'gateway' | 'ml' | 'policy' | 'device' | 'sensor' }[];
  connections: { from: string; to: string; strength: number }[];
}

export interface MetricCardsProps {
  snapshot: DashboardSnapshot;
}

export interface ThreatChartProps {
  threatHistory: ThreatPoint[];
}

export interface ThreatPostureProps {
  snapshot: DashboardSnapshot;
  threatLevel: ThreatLevel;
}

export interface EventFeedProps {
  events: ThreatEvent[];
}

export interface ActionsPanelProps {
  actions: ActionEntry[];
}

export interface SessionTableProps {
  sessions: SessionEntry[];
}

export interface TopologyPanelProps {
  topology: DashboardSnapshot['topology'];
  connections: DashboardSnapshot['connections'];
}

export interface DeviceHealthPanelProps {
  devices: DeviceHealth[];
}

export type TerminalConsoleProps = Record<string, never>;

export interface PanelProps {
  title: string;
  subtitle: string;
  children: ReactNode;
}

export interface MetricCardProps {
  label: string;
  value: string;
  detail: string;
  tone: 'cyan' | 'amber' | 'emerald' | 'purple';
}

export interface StatusMiniProps {
  label: string;
  value: string;
  tone: 'success' | 'warning' | 'danger' | 'info';
}
