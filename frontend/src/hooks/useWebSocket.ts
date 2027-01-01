import { useEffect, useState } from 'react';
import { useDashboardStore } from '../store/dashboardStore';
import type {
  DashboardGatewayEvent,
  ThreatLevel,
} from '../types';

type JsonRecord = Record<string, unknown>;

const POLL_INTERVAL_MS = 5000;
const INITIAL_RECONNECT_MS = 1000;
const MAX_RECONNECT_MS = 30000;
const RECONNECT_FAILURE_THRESHOLD = 5;
const threatLevels: ThreatLevel[] = ['green', 'yellow', 'orange', 'red'];

export interface WebSocketStatus {
  state: 'connecting' | 'connected' | 'disconnected' | 'mock';
  failedAttempts: number;
  reconnecting: boolean;
}

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isString(value: unknown): value is string {
  return typeof value === 'string';
}

function isNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

function isThreatLevel(value: unknown): value is ThreatLevel {
  return isString(value) && threatLevels.includes(value as ThreatLevel);
}

function parseGatewayEvent(message: string): DashboardGatewayEvent | null {
  let decoded: unknown;
  try {
    decoded = JSON.parse(message) as unknown;
  } catch {
    return null;
  }
  if (!isRecord(decoded)) return null;

  const type = isString(decoded.type) ? decoded.type : decoded.event;
  if (!isString(type)) return null;
  const rawPayload = decoded.payload ?? decoded.data ?? decoded;
  if (!isRecord(rawPayload)) return null;
  const payload = rawPayload;

  switch (type) {
    case 'summary_update':
      if (
        isNumber(payload.total_sessions)
        && isNumber(payload.active_sessions)
        && isNumber(payload.blocked_ips)
        && isNumber(payload.avg_threat)
        && isNumber(payload.max_threat)
      ) {
        return { type, payload: {
          total_sessions: payload.total_sessions,
          active_sessions: payload.active_sessions,
          blocked_ips: payload.blocked_ips,
          avg_threat: payload.avg_threat,
          max_threat: payload.max_threat,
        } };
      }
      return null;
    case 'threat_update':
      if (
        isString(payload.session_id)
        && isNumber(payload.threat_score)
        && isThreatLevel(payload.level)
        && (payload.attack_label === null || isString(payload.attack_label))
      ) {
        return { type, payload: {
          session_id: payload.session_id,
          threat_score: payload.threat_score,
          level: payload.level,
          attack_label: payload.attack_label,
        } };
      }
      return null;
    case 'session_created':
      if (isString(payload.session_id) && isString(payload.source) && isString(payload.target)) {
        return { type, payload: {
          session_id: payload.session_id,
          source: payload.source,
          target: payload.target,
        } };
      }
      return null;
    case 'session_terminated':
      if (isString(payload.session_id) && isString(payload.reason)) {
        return { type, payload: { session_id: payload.session_id, reason: payload.reason } };
      }
      return null;
    case 'key_rotated':
      if (isString(payload.session_id) && isString(payload.new_expiry)) {
        return { type, payload: {
          session_id: payload.session_id,
          new_expiry: payload.new_expiry,
        } };
      }
      return null;
    case 'ip_blocked':
      if (isString(payload.ip) && isString(payload.reason) && isString(payload.expires_at)) {
        return { type, payload: {
          ip: payload.ip,
          reason: payload.reason,
          expires_at: payload.expires_at,
        } };
      }
      return null;
    case 'action_executed':
      if (typeof payload.success === 'boolean' && isString(payload.action_type)) {
        return { type, payload: {
          action_type: payload.action_type,
          session_id: isString(payload.session_id) ? payload.session_id : '',
          device_id: isString(payload.device_id) ? payload.device_id : '',
          ip: isString(payload.ip) ? payload.ip : '',
          reason: isString(payload.reason) ? payload.reason : '',
          success: payload.success,
        } };
      }
      return null;
    case 'admin_alert':
      if (
        isString(payload.severity)
        && isString(payload.message)
        && isString(payload.session_id)
      ) {
        return { type, payload: {
          severity: payload.severity,
          message: payload.message,
          session_id: payload.session_id,
        } };
      }
      return null;
    case 'health_check':
      if (
        isString(payload.entropy_pool)
        && isString(payload.ml_service)
        && isNumber(payload.sessions)
      ) {
        return { type, payload: {
          entropy_pool: payload.entropy_pool,
          ml_service: payload.ml_service,
          sessions: payload.sessions,
        } };
      }
      return null;
    default:
      return null;
  }
}

function gatewayWebSocketUrl(): string {
  const gatewayUrl = new URL(import.meta.env.VITE_GATEWAY_URL || 'http://localhost:3000');
  gatewayUrl.protocol = gatewayUrl.protocol === 'https:' ? 'wss:' : 'ws:';
  gatewayUrl.pathname = '/ws';
  gatewayUrl.search = '';
  gatewayUrl.hash = '';
  return gatewayUrl.toString();
}

export function useWebSocket(): WebSocketStatus {
  const fetchDashboard = useDashboardStore((state) => state.fetchDashboard);
  const handleGatewayEvent = useDashboardStore((state) => state.handleGatewayEvent);
  const [status, setStatus] = useState<WebSocketStatus>(() =>
    import.meta.env.VITE_USE_MOCK === 'true'
      ? { state: 'mock', failedAttempts: 0, reconnecting: false }
      : { state: 'connecting', failedAttempts: 0, reconnecting: false });

  useEffect(() => {
    let active = true;
    let socket: WebSocket | null = null;
    let pollTimer: number | undefined;
    let reconnectTimer: number | undefined;
    let reconnectDelay = INITIAL_RECONNECT_MS;
    let failedAttempts = 0;

    const recordFailure = () => {
      failedAttempts += 1;
      setStatus({
        state: 'disconnected',
        failedAttempts,
        reconnecting: failedAttempts >= RECONNECT_FAILURE_THRESHOLD,
      });
    };

    const startPolling = () => {
      if (pollTimer === undefined) {
        pollTimer = window.setInterval(() => {
          void fetchDashboard();
        }, POLL_INTERVAL_MS);
      }
    };

    const stopPolling = () => {
      if (pollTimer !== undefined) {
        window.clearInterval(pollTimer);
        pollTimer = undefined;
      }
    };

    const scheduleReconnect = () => {
      if (!active || reconnectTimer !== undefined) return;
      const delay = reconnectDelay;
      reconnectDelay = Math.min(reconnectDelay * 2, MAX_RECONNECT_MS);
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = undefined;
        connect();
      }, delay);
    };

    const connect = () => {
      if (!active) return;
      try {
        socket = new WebSocket(gatewayWebSocketUrl());
      } catch {
        recordFailure();
        startPolling();
        scheduleReconnect();
        return;
      }
      const currentSocket = socket;
      currentSocket.onopen = () => {
        if (!active || socket !== currentSocket) return;
        reconnectDelay = INITIAL_RECONNECT_MS;
        failedAttempts = 0;
        setStatus({ state: 'connected', failedAttempts: 0, reconnecting: false });
        stopPolling();
      };
      currentSocket.onmessage = (message: MessageEvent<unknown>) => {
        if (!active || socket !== currentSocket || !isString(message.data)) return;
        const event = parseGatewayEvent(message.data);
        if (event) handleGatewayEvent(event);
      };
      currentSocket.onerror = () => {
        if (!active || socket !== currentSocket) return;
        socket = null;
        recordFailure();
        startPolling();
        scheduleReconnect();
        currentSocket.close();
      };
      currentSocket.onclose = () => {
        if (!active || socket !== currentSocket) return;
        socket = null;
        recordFailure();
        startPolling();
        scheduleReconnect();
      };
    };

    void fetchDashboard();
    startPolling();
    if (import.meta.env.VITE_USE_MOCK !== 'true') connect();

    return () => {
      active = false;
      stopPolling();
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      if (socket) {
        socket.onopen = null;
        socket.onmessage = null;
        socket.onerror = null;
        socket.onclose = null;
        socket.close();
      }
    };
  }, [fetchDashboard, handleGatewayEvent]);

  return status;
}
