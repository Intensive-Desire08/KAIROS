import type {
  DashboardSnapshot,
  DashboardSummaryData,
  DevicesResponse,
  SessionsResponse,
  TopologyResponse,
} from '../types';

export function mapGatewayDashboard(
  summary: DashboardSummaryData,
  sessionsResponse: SessionsResponse['data'],
  devicesResponse: DevicesResponse['data'],
  topologyResponse: TopologyResponse['data'],
  gatewayOnline: boolean,
): DashboardSnapshot {
  const sessions = sessionsResponse.map((session) => ({
    sessionId: session.session_id,
    source: session.source,
    target: session.target,
    status: session.status,
    duration: session.duration,
    rotationCount: session.rotation_count,
    keyLifetimeRemaining: session.key_lifetime_remaining,
    threatScore: session.current_threat_score,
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

  const topology = topologyResponse.nodes.map((node, index, nodes) => {
    const angle = (2 * Math.PI * index) / Math.max(nodes.length, 1);
    return {
      id: node.id,
      x: 50 + 36 * Math.cos(angle),
      y: 50 + 36 * Math.sin(angle),
      label: node.id,
      type: 'device' as const,
    };
  });

  return {
    summary,
    status: {
      status: gatewayOnline ? (summary.system_level === 'red' ? 'degraded' : 'ok') : 'unhealthy',
      timestamp: Date.now(),
      gatewayOnline,
      mlStatus: summary.ml_status,
      entropyStatus: summary.entropy_status,
    },
    threatHistory,
    events,
    sessions,
    devices,
    actions: [],
    topology,
    connections: topologyResponse.edges.map((edge) => ({
      from: edge.source,
      to: edge.target,
      strength: edge.threat_score,
    })),
  };
}
