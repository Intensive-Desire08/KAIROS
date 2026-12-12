import type {
  BlocklistEntry,
  DataMode,
  DashboardSummaryData,
  GatewayDevice,
  GatewayLogEntry,
  GatewaySession,
} from '../types';

export type ReportKind = 'session' | 'incident' | 'daily';
export type ReportTimeRange = '1h' | '24h' | '7d';
export type ReportSource = 'MOCK' | 'LIVE';

export interface ReportingData {
  summary: DashboardSummaryData;
  sessions: GatewaySession[];
  devices: GatewayDevice[];
  blocklist: BlocklistEntry[];
  logs: GatewayLogEntry[];
  source: DataMode;
}

export type ReportRequest =
  | { type: 'session'; sessionId: string }
  | { type: 'incident'; sessionId: string; timeRange: ReportTimeRange }
  | { type: 'daily' };

export interface ReportMetrics {
  dosCount: number;
  bruteForceCount: number;
  averageThreatScore: number;
  blockedIpCount: number;
}

export interface ReportDevice {
  id: string;
  type: string;
  status: string;
}

export interface ReportSessionDetails {
  sessionId: string;
  source: string;
  sourceType: string;
  target: string;
  targetType: string;
  createdAt: string;
  expiresAt: string;
  durationSeconds: number;
  rotationCount: number;
  keyLifetimeRemainingSeconds: number;
  peakThreat: number;
  peakLevel: string;
  attackLabels: string[];
  threatHistory: number[];
  actions: string[];
  devices: ReportDevice[];
}

interface ReportDocumentBase {
  type: ReportKind;
  title: string;
  generatedAt: string;
  source: ReportSource;
}

export interface SessionSummaryDocument extends ReportDocumentBase {
  type: 'session';
  session: ReportSessionDetails;
  metrics: ReportMetrics;
  recommendations: string[];
}

export interface IncidentReportDocument extends ReportDocumentBase {
  type: 'incident';
  session: ReportSessionDetails;
  timeRange: ReportTimeRange;
  timeline: { timestamp: string; event: string }[];
  metrics: ReportMetrics;
  recommendations: string[];
}

export interface DailyDigestDocument extends ReportDocumentBase {
  type: 'daily';
  summary: {
    totalSessions: number;
    activeSessions: number;
    blockedIpCount: number;
    totalThreats: number;
    dosCount: number;
    bruteForceCount: number;
    averageThreatScore: number;
    actionsTaken: number;
  };
  actionSummary: { action: string; count: number }[];
  topThreats: {
    sessionId: string;
    source: string;
    target: string;
    score: number;
    level: string;
    attackLabel: string;
  }[];
  systemHealth: {
    uptime: string;
    mlService: string;
    entropyPool: string;
  };
  metrics: ReportMetrics;
  recommendations: string[];
}

export type ReportDocument =
  | SessionSummaryDocument
  | IncidentReportDocument
  | DailyDigestDocument;

export interface ReportArtifact {
  type: ReportKind;
  source: ReportSource;
  generatedAt: string;
  text: string;
  json: ReportDocument;
}

export type ReportFormat = 'txt' | 'json';

const SESSION_TEMPLATE = `SESSION SUMMARY
Generated: {{generated_at}}
Data source: {{source_label}}

Session: {{session_id}}
Source: {{source}} ({{source_type}})
Target: {{target}} ({{target_type}})
Created: {{created_at}}
Expires: {{expires_at}}
Duration: {{duration}}
Key rotations: {{rotation_count}}
Key lifetime remaining: {{key_lifetime}}
Peak threat: {{peak_threat}} ({{peak_level}})
Attack labels: {{attack_labels}}
Threat history: {{threat_history}}
Devices: {{devices}}
Actions: {{actions}}

Recommendations:
{{recommendations}}`;

const INCIDENT_TEMPLATE = `INCIDENT REPORT
Generated: {{generated_at}}
Data source: {{source_label}}

Session: {{session_id}}
Time range: {{time_range}}
Incident: {{attack_labels}}
Source: {{source}} ({{source_type}})
Target: {{target}} ({{target_type}})
Created: {{created_at}}
Duration: {{duration}}
Peak threat: {{peak_threat}} ({{peak_level}})
Threat scores: {{threat_history}}
Devices involved: {{devices}}
Actions: {{actions}}
Timeline:
{{timeline}}

Recommendations:
{{recommendations}}`;

const DAILY_TEMPLATE = `DAILY SECURITY DIGEST
Generated: {{generated_at}}
Data source: {{source_label}}

Sessions: {{total_sessions}} total, {{active_sessions}} active
Blocked IPs: {{blocked_ip_count}}
Threats: {{total_threats}} total
DOS events: {{dos_count}}
Brute-force events: {{brute_force_count}}
Average threat score: {{average_threat_score}}
Actions taken: {{actions_taken}}
Action summary: {{action_summary}}
Top threats: {{top_threats}}
System health: uptime {{uptime}}, ML service {{ml_service}}, entropy pool {{entropy_pool}}

Recommendations:
{{recommendations}}`;

const KNOWN_LABELS = new Set(['DOS', 'BRUTE_FORCE', 'PORT_SCAN']);

const ACTION_LABELS: Record<string, string> = {
  admin_alert: 'Admin alert',
  force_reauth: 'Forced re-authentication',
  ip_blocked: 'IP blocked',
  key_rotated: 'Key rotation',
  rate_limited: 'Rate limited',
  threat_detected: 'Threat detected',
};

function sourceLabel(source: DataMode): ReportSource {
  return source === 'mock' ? 'MOCK' : 'LIVE';
}

function countThreatLabel(summary: DashboardSummaryData, label: string): number {
  const entry = Object.entries(summary.threats_by_label)
    .find(([name]) => name.toUpperCase() === label);
  return entry && Number.isFinite(entry[1]) ? entry[1] : 0;
}

function reportMetrics(data: ReportingData): ReportMetrics {
  return {
    dosCount: countThreatLabel(data.summary, 'DOS'),
    bruteForceCount: countThreatLabel(data.summary, 'BRUTE_FORCE'),
    averageThreatScore: data.summary.avg_threat_score,
    blockedIpCount: data.blocklist.length,
  };
}

export function generateRecommendations(metrics: ReportMetrics): string[] {
  const recommendations: string[] = [];
  if (metrics.dosCount > 10) {
    recommendations.push('DOS activity is high; consider rate limiting affected traffic.');
  }
  if (metrics.bruteForceCount > 5) {
    recommendations.push('Use stricter authentication or account lockout for brute-force activity.');
  }
  if (metrics.averageThreatScore > 0.3) {
    recommendations.push('Increase monitoring while the average threat score is elevated.');
  }
  if (metrics.blockedIpCount > 10) {
    recommendations.push('Review the blocklist for expired entries and legitimate devices.');
  }
  return recommendations.length > 0 ? recommendations : ['No additional actions are recommended.'];
}

function formatTimestamp(value: string): string {
  const timestamp = Date.parse(value);
  if (Number.isNaN(timestamp)) return 'Unknown';
  return new Date(timestamp).toISOString().replace('T', ' ').slice(0, 19);
}

function safeDeviceType(value: string): string {
  const types = ['base_station', 'drone', 'gateway', 'laptop', 'sensor'];
  return types.includes(value.toLowerCase()) ? value.toLowerCase() : 'other';
}

function safeIdentifier(value: string): string {
  return /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(value) ? value : 'REDACTED';
}

function safeDeviceStatus(value: string): string {
  const statuses = ['blocked', 'offline', 'online', 'suspicious'];
  const normalized = value.toLowerCase();
  return statuses.includes(normalized) ? normalized : 'unknown';
}

function safeHealthStatus(value: string, allowedValues: string[]): string {
  const normalized = value.toLowerCase();
  return allowedValues.includes(normalized) ? normalized : 'unknown';
}

function safeUptime(value: string): string {
  return /^\d+(?:d|h|m|s)(?:\s+\d+(?:d|h|m|s))*$/i.test(value) ? value : 'unknown';
}

function safeAttackLabel(value: string | null): string {
  if (!value) return 'None';
  const normalized = value.toUpperCase();
  return KNOWN_LABELS.has(normalized) ? normalized : 'OTHER';
}

function actionName(actionType: string | undefined): string {
  return actionType ? ACTION_LABELS[actionType.toLowerCase()] ?? 'Other action' : 'Security event';
}

function sessionActions(logs: GatewayLogEntry[], sessionId: string): string[] {
  const names = logs
    .filter((log) => log.session_id === sessionId)
    .map((log) => actionName(log.action_type));
  return [...new Set(names)];
}

function sessionDevices(session: GatewaySession, devices: GatewayDevice[]): ReportDevice[] {
  return devices
    .filter((device) => device.device_id === session.source || device.device_id === session.target)
    .map((device) => ({
      id: safeIdentifier(device.device_id),
      type: safeDeviceType(device.type),
      status: safeDeviceStatus(device.status),
    }));
}

function sessionDetails(data: ReportingData, session: GatewaySession): ReportSessionDetails {
  const peakThreat = Math.max(
    session.current_threat_score,
    ...session.threat_history,
  );
  const labels = session.attack_label ? [safeAttackLabel(session.attack_label)] : [];
  return {
    sessionId: safeIdentifier(session.session_id),
    source: safeIdentifier(session.source),
    sourceType: safeDeviceType(session.source_type),
    target: safeIdentifier(session.target),
    targetType: safeDeviceType(session.target_type),
    createdAt: formatTimestamp(session.created_at),
    expiresAt: formatTimestamp(session.expires_at),
    durationSeconds: session.duration,
    rotationCount: session.rotation_count,
    keyLifetimeRemainingSeconds: session.key_lifetime_remaining,
    peakThreat,
    peakLevel: session.level.toUpperCase(),
    attackLabels: labels,
    threatHistory: [...session.threat_history],
    actions: sessionActions(data.logs, session.session_id),
    devices: sessionDevices(session, data.devices),
  };
}

function selectedSession(data: ReportingData, sessionId: string): GatewaySession {
  const session = data.sessions.find((item) => item.session_id === sessionId);
  if (!session) throw new Error(`Session not found: ${sessionId}`);
  return session;
}

function recommendationText(recommendations: string[]): string {
  return recommendations.map((recommendation) => `- ${recommendation}`).join('\n');
}

function renderTemplate(template: string, placeholders: Record<string, string>): string {
  return template.replace(/\{\{([a-z_]+)\}\}/g, (_match, name: string) => (
    placeholders[name] ?? 'Not available'
  ));
}

function baseDocument<T extends ReportDocument>(
  type: ReportKind,
  generatedAt: string,
  data: ReportingData,
  text: string,
  json: T,
): ReportArtifact {
  return {
    type,
    source: sourceLabel(data.source),
    generatedAt,
    text,
    json,
  };
}

function templateSessionValues(
  session: ReportSessionDetails,
  source: ReportSource,
  generatedAt: string,
  recommendations: string[],
): Record<string, string> {
  return {
    actions: session.actions.join(', ') || 'None recorded',
    attack_labels: session.attackLabels.join(', ') || 'None detected',
    created_at: session.createdAt,
    devices: session.devices.map((device) => `${device.id} (${device.type}, ${device.status})`).join(', ')
      || 'None recorded',
    duration: `${Math.floor(session.durationSeconds / 60)} minutes ${session.durationSeconds % 60} seconds`,
    expires_at: session.expiresAt,
    generated_at: generatedAt,
    key_lifetime: `${session.keyLifetimeRemainingSeconds} seconds`,
    peak_level: session.peakLevel,
    peak_threat: session.peakThreat.toFixed(2),
    recommendations: recommendationText(recommendations),
    rotation_count: String(session.rotationCount),
    session_id: session.sessionId,
    source: session.source,
    source_label: source,
    source_type: session.sourceType,
    target: session.target,
    target_type: session.targetType,
    threat_history: session.threatHistory.map((score) => score.toFixed(2)).join(' -> ') || 'None recorded',
  };
}

export function buildSessionSummary(
  data: ReportingData,
  sessionId: string,
  generatedAt: string,
): ReportArtifact {
  const details = sessionDetails(data, selectedSession(data, sessionId));
  const metrics = reportMetrics(data);
  const recommendations = generateRecommendations(metrics);
  const source = sourceLabel(data.source);
  const text = renderTemplate(
    SESSION_TEMPLATE,
    templateSessionValues(details, source, generatedAt, recommendations),
  );
  return baseDocument('session', generatedAt, data, text, {
    type: 'session',
    title: 'Session Summary',
    generatedAt,
    source,
    session: details,
    metrics,
    recommendations,
  });
}

const TIME_RANGE_MS: Record<ReportTimeRange, number> = {
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
};

function logsInRange(
  logs: GatewayLogEntry[],
  sessionId: string,
  timeRange: ReportTimeRange,
  generatedAt: string,
): GatewayLogEntry[] {
  const start = Date.parse(generatedAt) - TIME_RANGE_MS[timeRange];
  return logs.filter((log) => {
    const timestamp = Date.parse(log.timestamp);
    return log.session_id === sessionId
      && Number.isFinite(timestamp)
      && timestamp >= start
      && timestamp <= Date.parse(generatedAt);
  });
}

export function buildIncidentReport(
  data: ReportingData,
  sessionId: string,
  timeRange: ReportTimeRange,
  generatedAt: string,
): ReportArtifact {
  const details = sessionDetails(data, selectedSession(data, sessionId));
  const metrics = reportMetrics(data);
  const recommendations = generateRecommendations(metrics);
  const timeline = logsInRange(data.logs, sessionId, timeRange, generatedAt)
    .map((log) => ({ timestamp: formatTimestamp(log.timestamp), event: actionName(log.action_type) }));
  const source = sourceLabel(data.source);
  const timeRangeLabel = timeRange === '1h' ? 'Last hour' : timeRange === '24h' ? 'Last 24 hours' : 'Last 7 days';
  const placeholders = {
    ...templateSessionValues(details, source, generatedAt, recommendations),
    attack_labels: details.attackLabels.join(', ') || 'Unclassified incident',
    timeline: timeline.map((event) => `${event.timestamp} | ${event.event}`).join('\n') || 'No events recorded in this time range.',
    time_range: timeRangeLabel,
  };
  const text = renderTemplate(INCIDENT_TEMPLATE, placeholders);
  return baseDocument('incident', generatedAt, data, text, {
    type: 'incident',
    title: 'Incident Report',
    generatedAt,
    source,
    session: details,
    timeRange,
    timeline,
    metrics,
    recommendations,
  });
}

function actionSummary(logs: GatewayLogEntry[]): { action: string; count: number }[] {
  const counts = new Map<string, number>();
  logs.forEach((log) => {
    const action = actionName(log.action_type);
    counts.set(action, (counts.get(action) ?? 0) + 1);
  });
  return [...counts].map(([action, count]) => ({ action, count }));
}

export function buildDailyDigest(data: ReportingData, generatedAt: string): ReportArtifact {
  const metrics = reportMetrics(data);
  const recommendations = generateRecommendations(metrics);
  const summary = {
    totalSessions: data.summary.total_sessions,
    activeSessions: data.summary.active_sessions,
    blockedIpCount: metrics.blockedIpCount,
    totalThreats: data.summary.total_threats,
    dosCount: metrics.dosCount,
    bruteForceCount: metrics.bruteForceCount,
    averageThreatScore: metrics.averageThreatScore,
    actionsTaken: data.summary.actions_taken,
  };
  const actions = actionSummary(data.logs);
  const topThreats = [...data.sessions]
    .sort((left, right) => right.current_threat_score - left.current_threat_score)
    .slice(0, 5)
    .map((session) => ({
      sessionId: safeIdentifier(session.session_id),
      source: safeIdentifier(session.source),
      target: safeIdentifier(session.target),
      score: session.current_threat_score,
      level: session.level.toUpperCase(),
      attackLabel: safeAttackLabel(session.attack_label),
    }));
  const source = sourceLabel(data.source);
  const placeholders = {
    actions_taken: String(summary.actionsTaken),
    action_summary: actions.map((item) => `${item.action}: ${item.count}`).join(', ') || 'None recorded',
    active_sessions: String(summary.activeSessions),
    average_threat_score: summary.averageThreatScore.toFixed(2),
    blocked_ip_count: String(summary.blockedIpCount),
    brute_force_count: String(summary.bruteForceCount),
    dos_count: String(summary.dosCount),
    entropy_pool: safeHealthStatus(data.summary.entropy_status, ['connected', 'disconnected', 'unknown']),
    generated_at: generatedAt,
    ml_service: safeHealthStatus(data.summary.ml_status, ['degraded', 'offline', 'operational', 'unknown']),
    recommendations: recommendationText(recommendations),
    source_label: source,
    top_threats: topThreats.map((threat) =>
      `${threat.sessionId} (${threat.source} -> ${threat.target}, ${threat.score.toFixed(2)}, ${threat.level})`,
    ).join('; ') || 'None recorded',
    total_sessions: String(summary.totalSessions),
    total_threats: String(summary.totalThreats),
    uptime: safeUptime(data.summary.system_uptime),
  };
  const text = renderTemplate(DAILY_TEMPLATE, placeholders);
  return baseDocument('daily', generatedAt, data, text, {
    type: 'daily',
    title: 'Daily Security Digest',
    generatedAt,
    source,
    summary,
    actionSummary: actions,
    topThreats,
    systemHealth: {
      uptime: safeUptime(data.summary.system_uptime),
      mlService: safeHealthStatus(data.summary.ml_status, ['degraded', 'offline', 'operational', 'unknown']),
      entropyPool: safeHealthStatus(data.summary.entropy_status, ['connected', 'disconnected', 'unknown']),
    },
    metrics,
    recommendations,
  });
}

export function buildReport(
  data: ReportingData,
  request: ReportRequest,
  generatedAt: string,
): ReportArtifact {
  switch (request.type) {
    case 'session':
      return buildSessionSummary(data, request.sessionId, generatedAt);
    case 'incident':
      return buildIncidentReport(data, request.sessionId, request.timeRange, generatedAt);
    case 'daily':
      return buildDailyDigest(data, generatedAt);
  }
}

export function serializeReport(report: ReportArtifact, format: ReportFormat): string {
  return format === 'txt' ? report.text : JSON.stringify(report.json, null, 2);
}
