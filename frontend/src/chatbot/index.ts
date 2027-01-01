import type {
  ActionEntry,
  BlocklistEntry,
  DashboardSnapshot,
  DataMode,
  GatewayLogEntry,
} from '../types';
import { getThreatLevelFromScore } from '../utils/threatLevel';

export type ChatIntent =
  | 'THREAT_LEVEL'
  | 'THREAT_HIGHEST'
  | 'SHOW_SESSIONS'
  | 'SHOW_DEVICES'
  | 'DEVICE_STATUS'
  | 'BLOCKLIST_COUNT'
  | 'BLOCKLIST_SHOW'
  | 'SHOW_ACTIONS'
  | 'LOGS_SESSION'
  | 'LOGS_TIME'
  | 'SYSTEM_STATUS'
  | 'UNBLOCK_IP'
  | 'ROTATE_KEY'
  | 'HELP'
  | 'FALLBACK';

export interface IntentMatch {
  intent: ChatIntent;
  deviceId?: string;
  ip?: string;
  sessionId?: string;
  time?: string;
  rotateAll?: boolean;
  countRequested?: boolean;
  suggestions?: string[];
}

export interface ChatbotData {
  snapshot: DashboardSnapshot;
  blocklist: BlocklistEntry[];
  logs: GatewayLogEntry[];
  dataMode: DataMode;
  offline: boolean;
}

export type ChatbotAction =
  | { type: 'unblock'; ip: string }
  | { type: 'rotate'; sessionId: string | null };

export interface ChatbotAnswer {
  intent: ChatIntent;
  text: string;
  action?: ChatbotAction;
}

const HELP_TEXT = [
  'You can ask about the threat level, highest-scoring device, active sessions, registered devices, device status,',
  'blocklist, recent actions, logs by session or time, and system health.',
  'You can also request an IP unblock or key rotation; those actions require a separate CONFIRM reply.',
].join(' ');

interface IntentKeyword {
  phrase: string;
  weight: number;
}

const INTENT_KEYWORDS: Record<ChatIntent, readonly IntentKeyword[]> = {
  THREAT_LEVEL: [
    { phrase: 'threat level', weight: 4 },
    { phrase: 'threat', weight: 2 },
    { phrase: 'threats', weight: 2 },
    { phrase: 'risk', weight: 2 },
    { phrase: 'risks', weight: 2 },
    { phrase: 'risky', weight: 2 },
    { phrase: 'attack', weight: 2 },
    { phrase: 'attacks', weight: 2 },
    { phrase: 'danger', weight: 2 },
    { phrase: 'dangers', weight: 2 },
    { phrase: 'dangerous', weight: 2 },
    { phrase: 'safe', weight: 2 },
    { phrase: 'score', weight: 1 },
    { phrase: 'level', weight: 1 },
  ],
  THREAT_HIGHEST: [
    { phrase: 'highest threat', weight: 4 },
    { phrase: 'highest score', weight: 4 },
    { phrase: 'highest scoring', weight: 3 },
    { phrase: 'most threatening', weight: 3 },
    { phrase: 'maximum threat', weight: 3 },
    { phrase: 'top threat', weight: 3 },
    { phrase: 'greatest threat', weight: 3 },
    { phrase: 'greatest score', weight: 3 },
    { phrase: 'highest', weight: 1 },
    { phrase: 'top', weight: 1 },
    { phrase: 'most', weight: 1 },
    { phrase: 'threat', weight: 1 },
    { phrase: 'score', weight: 1 },
  ],
  SHOW_SESSIONS: [
    { phrase: 'active session', weight: 3 },
    { phrase: 'session', weight: 2 },
    { phrase: 'sessions', weight: 2 },
    { phrase: 'connection', weight: 2 },
    { phrase: 'connections', weight: 2 },
    { phrase: 'channel', weight: 2 },
    { phrase: 'channels', weight: 2 },
    { phrase: 'show', weight: 1 },
    { phrase: 'list', weight: 1 },
    { phrase: 'active', weight: 1 },
    { phrase: 'open', weight: 1 },
  ],
  SHOW_DEVICES: [
    { phrase: 'show devices', weight: 4 },
    { phrase: 'list devices', weight: 4 },
    { phrase: 'registered devices', weight: 4 },
    { phrase: 'device registry', weight: 4 },
  ],
  DEVICE_STATUS: [
    { phrase: 'device', weight: 2 },
    { phrase: 'devices', weight: 2 },
    { phrase: 'drone', weight: 2 },
    { phrase: 'drones', weight: 2 },
    { phrase: 'laptop', weight: 2 },
    { phrase: 'laptops', weight: 2 },
    { phrase: 'station', weight: 2 },
    { phrase: 'stations', weight: 2 },
    { phrase: 'endpoint', weight: 2 },
    { phrase: 'endpoints', weight: 2 },
    { phrase: 'online', weight: 2 },
    { phrase: 'offline', weight: 2 },
    { phrase: 'status', weight: 1 },
  ],
  BLOCKLIST_COUNT: [
    { phrase: 'blocked ip', weight: 3 },
    { phrase: 'blocked ips', weight: 3 },
    { phrase: 'blocked address', weight: 3 },
    { phrase: 'blocked addresses', weight: 3 },
    { phrase: 'blocklist', weight: 2 },
    { phrase: 'block list', weight: 2 },
    { phrase: 'banned', weight: 2 },
    { phrase: 'blocked', weight: 1 },
    { phrase: 'ip', weight: 1 },
    { phrase: 'ips', weight: 1 },
    { phrase: 'address', weight: 1 },
    { phrase: 'addresses', weight: 1 },
    { phrase: 'count', weight: 1 },
    { phrase: 'number', weight: 1 },
  ],
  BLOCKLIST_SHOW: [
    { phrase: 'blocked ip', weight: 3 },
    { phrase: 'blocked ips', weight: 3 },
    { phrase: 'blocked address', weight: 4 },
    { phrase: 'blocked addresses', weight: 5 },
    { phrase: 'which ips', weight: 4 },
    { phrase: 'banned ips', weight: 3 },
    { phrase: 'blocklist', weight: 2 },
    { phrase: 'block list', weight: 2 },
    { phrase: 'banned', weight: 2 },
    { phrase: 'show', weight: 1 },
    { phrase: 'list', weight: 1 },
    { phrase: 'display', weight: 1 },
    { phrase: 'view', weight: 1 },
    { phrase: 'ip', weight: 1 },
    { phrase: 'ips', weight: 1 },
  ],
  SHOW_ACTIONS: [
    { phrase: 'recent actions', weight: 4 },
    { phrase: 'action', weight: 2 },
    { phrase: 'actions', weight: 2 },
    { phrase: 'response', weight: 2 },
    { phrase: 'responses', weight: 2 },
    { phrase: 'mitigation', weight: 2 },
    { phrase: 'mitigations', weight: 2 },
    { phrase: 'recent', weight: 1 },
    { phrase: 'history', weight: 1 },
    { phrase: 'show', weight: 1 },
    { phrase: 'list', weight: 1 },
    { phrase: 'display', weight: 1 },
  ],
  LOGS_SESSION: [
    { phrase: 'logs for session', weight: 4 },
    { phrase: 'session logs', weight: 4 },
    { phrase: 'log', weight: 2 },
    { phrase: 'logs', weight: 2 },
    { phrase: 'session', weight: 2 },
    { phrase: 'event', weight: 1 },
    { phrase: 'events', weight: 1 },
  ],
  LOGS_TIME: [
    { phrase: 'logs around', weight: 4 },
    { phrase: 'log', weight: 1 },
    { phrase: 'logs', weight: 1 },
    { phrase: 'happened', weight: 2 },
    { phrase: 'time', weight: 2 },
    { phrase: 'timestamp', weight: 2 },
    { phrase: 'around', weight: 1 },
    { phrase: 'event', weight: 1 },
    { phrase: 'events', weight: 1 },
  ],
  SYSTEM_STATUS: [
    { phrase: 'system health', weight: 4 },
    { phrase: 'system status', weight: 4 },
    { phrase: 'system', weight: 3 },
    { phrase: 'gateway', weight: 3 },
    { phrase: 'health', weight: 3 },
    { phrase: 'operational', weight: 2 },
    { phrase: 'healthy', weight: 2 },
    { phrase: 'online', weight: 1 },
    { phrase: 'offline', weight: 1 },
    { phrase: 'status', weight: 1 },
  ],
  UNBLOCK_IP: [
    { phrase: 'unblock', weight: 5 },
    { phrase: 'ip', weight: 1 },
    { phrase: 'blocked', weight: 1 },
  ],
  ROTATE_KEY: [
    { phrase: 'rotate key', weight: 5 },
    { phrase: 'rotate keys', weight: 5 },
    { phrase: 'rotate', weight: 3 },
    { phrase: 'key', weight: 1 },
    { phrase: 'keys', weight: 1 },
  ],
  HELP: [
    { phrase: 'what can i ask', weight: 4 },
    { phrase: 'help', weight: 4 },
    { phrase: 'examples', weight: 3 },
    { phrase: 'commands', weight: 3 },
    { phrase: 'usage', weight: 2 },
  ],
  FALLBACK: [],
};

const INTENT_SUGGESTIONS: Record<Exclude<ChatIntent, 'FALLBACK'>, string> = {
  THREAT_LEVEL: 'threat level',
  THREAT_HIGHEST: 'highest threat device',
  SHOW_SESSIONS: 'active sessions',
  SHOW_DEVICES: 'registered devices',
  DEVICE_STATUS: 'device status',
  BLOCKLIST_COUNT: 'blocked IP count',
  BLOCKLIST_SHOW: 'show blocklist',
  SHOW_ACTIONS: 'recent actions',
  LOGS_SESSION: 'session logs',
  LOGS_TIME: 'logs by time',
  SYSTEM_STATUS: 'system status',
  UNBLOCK_IP: 'unblock a blocked IP',
  ROTATE_KEY: 'rotate keys for a session',
  HELP: 'help',
};

const MIN_INTENT_SCORE = 2;

function normalizeQuery(query: string): string {
  return query.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
}

function containsPhrase(normalized: string, phrase: string): boolean {
  return ` ${normalized} `.includes(` ${phrase} `);
}

function scoreIntent(normalized: string, intent: ChatIntent): number {
  return INTENT_KEYWORDS[intent].reduce(
    (score, keyword) => score + (containsPhrase(normalized, keyword.phrase) ? keyword.weight : 0),
    0,
  );
}

function isCountQuestion(normalized: string): boolean {
  return /\b(?:how many|count|number of|total)\b/.test(normalized);
}

function hasOneOf(normalized: string, terms: readonly string[]): boolean {
  return terms.some((term) => containsPhrase(normalized, term));
}

function countIntent(normalized: string): Exclude<ChatIntent, 'FALLBACK'> | null {
  if (hasOneOf(normalized, ['blocklist', 'block list', 'banned', 'ip', 'ips', 'address', 'addresses'])) {
    return 'BLOCKLIST_COUNT';
  }
  if (hasOneOf(normalized, [
    'device', 'devices', 'drone', 'drones', 'laptop', 'laptops',
    'station', 'stations', 'endpoint', 'endpoints',
  ])) {
    return 'DEVICE_STATUS';
  }
  if (hasOneOf(normalized, [
    'session', 'sessions', 'connection', 'connections', 'channel', 'channels',
  ])) {
    return 'SHOW_SESSIONS';
  }
  if (hasOneOf(normalized, [
    'threat', 'threats', 'risk', 'risks', 'attack', 'attacks', 'danger', 'dangers',
  ])) {
    return 'THREAT_LEVEL';
  }
  return null;
}

function explicitUnblockIp(query: string, normalized: string): string | null {
  const command = /^(?:(?:please|can you|could you|would you|i want to|i need to) )?unblock(?: ip)? [a-z0-9 ]+$/.test(normalized);
  if (!command) return null;
  return query.match(/\bunblock(?:\s+ip)?\s+([^\s,;?!]+)/i)?.[1] ?? null;
}

function explicitKeyRotation(
  normalized: string,
  query: string,
): { rotateAll: boolean; sessionId?: string } | null {
  const prefix = '(?:(?:please|can you|could you|would you|i want to|i need to) )?';
  const command = new RegExp(
    `^${prefix}(?:rotate all keys?|rotate keys? for (?:session )?[a-z0-9 ]+)$`,
  );
  if (!command.test(normalized)) return null;
  if (/\brotate all keys?\b/i.test(query)) return { rotateAll: true };
  const sessionId = query.match(
    /\brotate\s+keys?\s+for\s+(?:session\s+)?([a-z0-9_-]+)/i,
  )?.[1];
  return sessionId && sessionId.toLowerCase() !== 'all'
    ? { rotateAll: false, sessionId }
    : null;
}

export function matchIntent(query: string): IntentMatch {
  const text = query.trim().replace(/\s+/g, ' ');
  const normalized = normalizeQuery(text);
  const actionIp = explicitUnblockIp(text, normalized);
  const keyRotation = explicitKeyRotation(normalized, text);
  const hasTime = /\b\d{1,2}:\d{2}\s*(?:am|pm)?\b/i.test(text);
  const isCount = isCountQuestion(normalized);
  const scores = new Map<ChatIntent, number>();

  for (const intent of Object.keys(INTENT_KEYWORDS) as ChatIntent[]) {
    if (intent === 'FALLBACK') continue;
    if (intent === 'UNBLOCK_IP' && !actionIp) {
      scores.set(intent, 0);
      continue;
    }
    if (intent === 'ROTATE_KEY' && !keyRotation) {
      scores.set(intent, 0);
      continue;
    }
    scores.set(intent, scoreIntent(normalized, intent));
  }

  if (hasTime && hasOneOf(normalized, ['log', 'logs', 'happened', 'event', 'events'])) {
    scores.set('LOGS_TIME', (scores.get('LOGS_TIME') ?? 0) + 4);
  }
  if (
    hasOneOf(normalized, ['session', 'sessions'])
    && hasOneOf(normalized, ['log', 'logs', 'event', 'events'])
  ) {
    scores.set('LOGS_SESSION', (scores.get('LOGS_SESSION') ?? 0) + 3);
  }
  if (
    hasOneOf(normalized, ['show', 'list', 'display', 'view'])
    && hasOneOf(normalized, [
      'blocklist', 'block list', 'blocked', 'banned', 'ip', 'ips', 'address', 'addresses',
    ])
  ) {
    scores.set('BLOCKLIST_SHOW', (scores.get('BLOCKLIST_SHOW') ?? 0) + 3);
  }
  if (
    /\b(?:show|list|display|view)\s+(?:(?:me|all|registered)\s+)*(?:the\s+)?devices?\b/i.test(normalized)
  ) {
    scores.set('SHOW_DEVICES', (scores.get('SHOW_DEVICES') ?? 0) + 4);
  }
  if (isCount) {
    const countTarget = countIntent(normalized);
    if (countTarget) scores.set(countTarget, (scores.get(countTarget) ?? 0) + 4);
  }

  const ranked = [...scores.entries()]
    .filter(([, score]) => score > 0)
    .sort((left, right) => right[1] - left[1]);
  const highestScore = ranked[0]?.[1] ?? 0;
  const leading = ranked.filter(([, score]) => score === highestScore);
  if (highestScore < MIN_INTENT_SCORE || leading.length !== 1) {
    const suggestedIntents = leading
      .slice(0, 3)
      .map(([intent]) => intent as Exclude<ChatIntent, 'FALLBACK'>);
    return {
      intent: 'FALLBACK',
      suggestions: suggestedIntents.map((intent) => INTENT_SUGGESTIONS[intent]),
    };
  }

  const intent = leading[0]?.[0];
  if (!intent || intent === 'FALLBACK') return { intent: 'FALLBACK' };

  const match: IntentMatch = { intent };
  const countTarget = isCount ? countIntent(normalized) : null;
  if (isCount && countTarget === intent) match.countRequested = true;
  if (intent === 'UNBLOCK_IP' && actionIp) match.ip = actionIp;
  if (intent === 'ROTATE_KEY' && keyRotation) {
    match.rotateAll = keyRotation.rotateAll;
    if (keyRotation.sessionId) match.sessionId = keyRotation.sessionId.toLowerCase();
  }
  if (intent === 'DEVICE_STATUS') {
    const device = text.match(
      /\b(?:status|state)\s+(?:of\s+)?(?:device\s+)?([a-z0-9_-]+)|\b(?:device|drone|laptop|station|endpoint)\s+([a-z0-9_-]+)/i,
    );
    const deviceId = device?.[1] ?? device?.[2];
    if (deviceId && !['device', 'devices'].includes(deviceId.toLowerCase())) {
      match.deviceId = deviceId.toLowerCase();
    }
  }
  if (intent === 'LOGS_SESSION') {
    const sessionId = text.match(/\bsession\s+([a-z0-9_-]+)/i)?.[1];
    if (sessionId) match.sessionId = sessionId.toLowerCase();
  }
  if (intent === 'LOGS_TIME') {
    const time = text.match(/\b(\d{1,2}:\d{2}\s*(?:am|pm)?)\b/i)?.[1];
    if (time) match.time = time;
  }
  return match;
}

export function redactSensitiveText(value: string): string {
  return value
    .replace(/\bbearer\s+[a-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
    .replace(
      /(["']?[a-z0-9_-]*(?:key|token|password|passwd|credential|secret|authorization)["']?\s*(?:is\s+|[:=]\s*))(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)/gi,
      '$1[REDACTED]',
    );
}

function formatScore(score: number): string {
  return Number.isFinite(score) ? score.toFixed(2) : 'unavailable';
}

function formatLog(log: GatewayLogEntry): string {
  const date = new Date(log.timestamp);
  const timestamp = Number.isNaN(date.getTime()) ? log.timestamp : date.toLocaleString();
  return `${timestamp} | ${redactSensitiveText(log.level)} | ${redactSensitiveText(log.message)}`;
}

function minutesOfDay(value: string): number | null {
  const match = value.match(/(\d{1,2}):(\d{2})\s*(am|pm)?/i);
  if (!match) return null;
  let hours = Number(match[1]);
  const minutes = Number(match[2]);
  if (hours > 23 || minutes > 59) return null;
  const meridiem = match[3]?.toLowerCase();
  if (meridiem) {
    if (hours < 1 || hours > 12) return null;
    hours = (hours % 12) + (meridiem === 'pm' ? 12 : 0);
  }
  return hours * 60 + minutes;
}

function buildActionAnswer(match: IntentMatch, data: ChatbotData): ChatbotAnswer {
  if (match.intent === 'UNBLOCK_IP') {
    if (!match.ip) {
      return { intent: match.intent, text: 'Specify the IP address to unblock.' };
    }
    const entry = data.blocklist.find((item) => item.ip.toLowerCase() === match.ip?.toLowerCase());
    if (!entry) {
      return { intent: match.intent, text: `IP ${match.ip} is not in the current blocklist.` };
    }
    return {
      intent: match.intent,
      text: `Unblock IP ${redactSensitiveText(entry.ip)}? Reply CONFIRM to proceed or CANCEL.`,
      action: { type: 'unblock', ip: entry.ip },
    };
  }

  if (match.rotateAll) {
    return {
      intent: match.intent,
      text: 'Rotate all session keys? Reply CONFIRM to proceed or CANCEL.',
      action: { type: 'rotate', sessionId: null },
    };
  }
  if (!match.sessionId) {
    return { intent: match.intent, text: 'Specify a session ID or ask to rotate all keys.' };
  }
  const session = data.snapshot.sessions.find(
    (item) => item.sessionId.toLowerCase() === match.sessionId?.toLowerCase(),
  );
  if (!session) {
    return { intent: match.intent, text: `Session ${match.sessionId} was not found.` };
  }
  return {
    intent: match.intent,
    text: `Rotate the key for session ${redactSensitiveText(session.sessionId)}? Reply CONFIRM to proceed or CANCEL.`,
    action: { type: 'rotate', sessionId: session.sessionId },
  };
}

export function answerQuery(query: string, data: ChatbotData): ChatbotAnswer {
  const match = matchIntent(query);
  const { snapshot } = data;

  switch (match.intent) {
    case 'THREAT_LEVEL':
      if (match.countRequested) {
        return { intent: match.intent, text: `${snapshot.summary.total_threats} recorded threats.` };
      }
      return {
        intent: match.intent,
        text: `Current threat level: ${snapshot.summary.system_level.toUpperCase()}. Highest score: ${formatScore(snapshot.summary.max_threat_score)}.`,
      };
    case 'THREAT_HIGHEST': {
      const session = snapshot.sessions.find(
        (item) => item.sessionId === snapshot.summary.max_threat_session,
      ) ?? [...snapshot.sessions].sort((a, b) => b.threatScore - a.threatScore)[0];
      return {
        intent: match.intent,
        text: session
          ? `Device ${redactSensitiveText(session.source)} has the highest threat score at ${formatScore(session.threatScore)} (${getThreatLevelFromScore(session.threatScore).toUpperCase()}).`
          : `Highest threat score: ${formatScore(snapshot.summary.max_threat_score)}.`,
      };
    }
    case 'SHOW_SESSIONS': {
      const sessions = snapshot.sessions.filter((item) => item.status.toLowerCase() === 'active');
      if (match.countRequested) {
        return { intent: match.intent, text: `${snapshot.summary.active_sessions} active sessions.` };
      }
      return {
        intent: match.intent,
        text: sessions.length === 0
          ? 'There are no active sessions.'
          : `Active sessions (${sessions.length}): ${sessions.map((item) =>
            `${redactSensitiveText(item.sessionId)} (${formatScore(item.threatScore)})`,
          ).join('; ')}.`,
      };
    }
    case 'SHOW_DEVICES':
      return {
        intent: match.intent,
        text: snapshot.devices.length === 0
          ? 'There are no registered devices.'
          : `Registered devices (${snapshot.devices.length}): ${snapshot.devices.map((device) =>
            `${redactSensitiveText(device.id)} (${redactSensitiveText(device.status)})`,
          ).join('; ')}.`,
      };
    case 'DEVICE_STATUS': {
      if (match.countRequested) {
        return { intent: match.intent, text: `${snapshot.devices.length} registered devices.` };
      }
      if (!match.deviceId) return { intent: match.intent, text: 'Specify a device ID.' };
      const device = snapshot.devices.find((item) => item.id.toLowerCase() === match.deviceId);
      return {
        intent: match.intent,
        text: device
          ? `Device ${redactSensitiveText(device.id)} is ${redactSensitiveText(device.status)}, with ${device.activeSessions} active sessions; last seen ${redactSensitiveText(device.lastSeen)}.`
          : `Device ${redactSensitiveText(match.deviceId)} was not found.`,
      };
    }
    case 'BLOCKLIST_COUNT':
      return { intent: match.intent, text: `${data.blocklist.length} IP${data.blocklist.length === 1 ? '' : 's'} currently blocked.` };
    case 'BLOCKLIST_SHOW':
      return {
        intent: match.intent,
        text: data.blocklist.length === 0
          ? 'The blocklist is empty.'
          : `Blocked IPs: ${data.blocklist.map((item) => redactSensitiveText(item.ip)).join(', ')}.`,
      };
    case 'SHOW_ACTIONS': {
      const actions: ActionEntry[] = snapshot.actions.slice(0, 5);
      return {
        intent: match.intent,
        text: actions.length === 0
          ? 'No recent actions.'
          : `Recent actions: ${actions.map((item) =>
            `${redactSensitiveText(item.type)} for ${redactSensitiveText(item.target)} (${item.status})`,
          ).join('; ')}.`,
      };
    }
    case 'LOGS_SESSION': {
      if (!match.sessionId) return { intent: match.intent, text: 'Specify a session ID.' };
      const logs = data.logs.filter((item) => item.session_id?.toLowerCase() === match.sessionId);
      return {
        intent: match.intent,
        text: logs.length === 0
          ? `No logs found for session ${redactSensitiveText(match.sessionId)}.`
          : `Logs for session ${redactSensitiveText(match.sessionId)}: ${logs.slice(0, 5).map(formatLog).join('; ')}.`,
      };
    }
    case 'LOGS_TIME': {
      const requestedTime = match.time ? minutesOfDay(match.time) : null;
      if (requestedTime === null) {
        return { intent: match.intent, text: 'Specify a time in HH:MM format.' };
      }
      const logs = data.logs.filter((item) => {
        const date = new Date(item.timestamp);
        if (Number.isNaN(date.getTime())) return false;
        const logMinute = date.getHours() * 60 + date.getMinutes();
        const difference = Math.abs(logMinute - requestedTime);
        return Math.min(difference, 1440 - difference) <= 30;
      });
      return {
        intent: match.intent,
        text: logs.length === 0
          ? `No logs found within 30 minutes of ${redactSensitiveText(match.time ?? '')}.`
          : `Logs around ${redactSensitiveText(match.time ?? '')}: ${logs.slice(0, 5).map(formatLog).join('; ')}.`,
      };
    }
    case 'SYSTEM_STATUS':
      return {
        intent: match.intent,
        text: `System ${snapshot.status.status}; gateway ${snapshot.status.gatewayOnline ? 'online' : 'offline'}; ${snapshot.summary.active_sessions} active sessions; ${snapshot.summary.blocked_ips} blocked IPs; ML ${redactSensitiveText(snapshot.status.mlStatus)}; entropy ${redactSensitiveText(snapshot.status.entropyStatus)}.`,
      };
    case 'UNBLOCK_IP':
    case 'ROTATE_KEY':
      return buildActionAnswer(match, data);
    case 'HELP':
      return { intent: match.intent, text: HELP_TEXT };
    case 'FALLBACK':
      return {
        intent: match.intent,
        text: match.suggestions?.length
          ? `I did not understand that. Did you mean: ${match.suggestions.join(' or ')}?`
          : 'I did not understand that. Ask about threats, sessions, devices, blocklist, actions, logs, system status, or help.',
      };
  }
}

export function formatChatbotAnswer(
  text: string,
  mode: DataMode,
  origin?: 'gateway' | 'local',
): string {
  const safeText = redactSensitiveText(text);
  if (mode === 'mock') return `[MOCK] ${safeText}`;
  if (origin === 'gateway') return `[LIVE] ${safeText}`;
  return origin === 'local' && mode === 'live' ? `[LOCAL · LIVE DATA] ${safeText}` : safeText;
}

export function isConfirmationReply(reply: string): 'confirm' | 'cancel' | null {
  const normalized = reply.trim().toLowerCase().replace(/[.!?]+$/, '');
  if (['confirm', 'yes', 'confirm unblock', 'confirm rotation', 'proceed'].includes(normalized)) {
    return 'confirm';
  }
  if (['cancel', 'no', 'stop'].includes(normalized)) return 'cancel';
  return null;
}

