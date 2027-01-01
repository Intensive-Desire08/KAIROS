import type {
  ActionEntry,
  DashboardSnapshot,
  DashboardSummaryData,
  DevicesResponse,
  GatewayLogEntry,
  HeatmapResponse,
  SessionsResponse,
  TopologyResponse,
} from '../types';
import { getThreatLevelFromScore } from '../utils/threatLevel';

export const ACTION_LOG_BUFFER_SIZE = 100;

function logSeverity(level: string): ActionEntry['severity'] {
  switch (level.toLowerCase()) {
    case 'critical':
    case 'error':
      return 'critical';
    case 'warning':
    case 'warn':
      return 'high';
    case 'notice':
      return 'medium';
    default:
      return 'low';
  }
}

function safeLogLabel(value: string | undefined, fallback: string): string {
  const safeValue = value?.replace(/[^a-zA-Z0-9._:-]/g, '').slice(0, 64);
  return safeValue || fallback;
}

export function mapGatewayLogsToActions(logs: GatewayLogEntry[]): ActionEntry[] {
  return logs.slice(0, ACTION_LOG_BUFFER_SIZE).map((log) => {
    const type = safeLogLabel(log.action_type, 'Gateway event');
    const timestamp = Date.parse(log.timestamp);
    const target = safeLogLabel(log.device_id ?? log.session_id, 'gateway');
    const failed = ['error', 'failed'].includes(log.level.toLowerCase());
    return {
      id: safeLogLabel(log.id, 'gateway-log'),
      type: type.replace(/[_-]/g, ' '),
      target,
      severity: logSeverity(log.level),
      status: failed ? 'failed' : 'complete',
      summary: `${type.replace(/[_-]/g, ' ')} recorded at ${
        Number.isNaN(timestamp) ? 'an unknown time' : new Date(timestamp).toLocaleString()
      }.`,
    };
  });
}

export function mapGatewayDashboard(
  summary: DashboardSummaryData,
  sessionsResponse: SessionsResponse['data'],
  devicesResponse: DevicesResponse['data'],
  topologyResponse: TopologyResponse['data'],
  heatmapResponse: HeatmapResponse['data'],
  gatewayOnline: boolean,
  actions: ActionEntry[] = [],
): DashboardSnapshot {
  const sessions = sessionsResponse.map((session) => ({
    sessionId: session.session_id,
    source: session.source,
    target: session.target,
    createdAt: session.created_at,
    expiresAt: session.expires_at,
    status: session.status,
    duration: session.duration,
    rotationCount: session.rotation_count,
    keyLifetimeRemaining: session.key_lifetime_remaining,
    keyLifetimeTotal: Math.max(
      session.key_lifetime_remaining,
      Math.max(0, Math.round(
        (Date.parse(session.expires_at) - Date.parse(session.created_at)) / 1000,
      ) || 0),
    ),
    threatScore: session.current_threat_score,
    level: session.level,
    attackLabel: session.attack_label,
    threatHistory: session.threat_history,
  }));

  const history = sessionsResponse.flatMap((session) =>
    session.threat_history.map((score) => ({ score, events: 0 })),
  );
  const threatHistory = (history.length > 0
    ? history
    : [{ score: summary.avg_threat_score, events: summary.total_threats }]
  ).map((point, index) => ({
    time: `T${index + 1}`,
    score: point.score,
    events: point.events,
  }));

  const devices = devicesResponse.map((device) => ({
    id: device.device_id,
    name: device.device_id,
    type: device.type,
    status: device.status,
    activeSessions: device.active_sessions,
    lastSeen: device.last_seen,
    publicKeyFingerprint: device.public_key_fingerprint ?? null,
    isBlocked: device.is_blocked,
    rateLimit: device.rate_limit,
  }));

  const events = sessionsResponse
    .filter((session) => session.attack_label !== null || session.current_threat_score >= 0.5)
    .map((session) => ({
      id: session.session_id,
      type: session.attack_label ?? 'threat',
      level: session.level,
      source: session.source,
      target: session.target,
      score: session.current_threat_score,
      timestamp: session.created_at,
      description: session.attack_label
        ? `${session.attack_label} detected for session ${session.session_id}`
        : `Threat score elevated for session ${session.session_id}`,
    }));

  const systemLevel = getThreatLevelFromScore(summary.max_threat_score);

  return {
    summary: {
      ...summary,
      system_level: systemLevel,
    },
    status: {
      status: gatewayOnline ? (systemLevel === 'red' ? 'degraded' : 'ok') : 'unhealthy',
      timestamp: Date.now(),
      gatewayOnline,
      mlStatus: summary.ml_status,
      entropyStatus: summary.entropy_status,
    },
    threatHistory,
    events,
    sessions,
    devices,
    heatmap: heatmapResponse,
    actions,
    topology: topologyResponse.nodes,
    connections: topologyResponse.edges,
  };
}
