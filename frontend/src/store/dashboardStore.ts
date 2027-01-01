import { create } from 'zustand';
import { gatewayApi } from '../services/api';
import {
  ACTION_LOG_BUFFER_SIZE,
  mapGatewayDashboard,
  mapGatewayLogsToActions,
} from '../services/dashboardMapper';
import { hasStoredAuthToken } from '../services/auth';
import { mockDashboardSnapshot } from '../mockData';
import { mockActions, mockBlocklist, mockLogs } from '../services/mock';
import { getThreatLevelFromScore } from '../utils/threatLevel';
import type {
  DashboardGatewayEvent,
  DashboardSnapshot,
  DataMode,
  BlocklistEntry,
  GatewayLogEntry,
  ThreatLevel,
} from '../types';

interface DashboardState {
  snapshot: DashboardSnapshot;
  blocklist: BlocklistEntry[];
  logs: GatewayLogEntry[];
  loading: boolean;
  error: string | null;
  chatbotLoading: boolean;
  chatbotError: string | null;
  dataMode: DataMode;
  offline: boolean;
  fetchDashboard: () => Promise<void>;
  fetchChatbotData: () => Promise<void>;
  tickKeyLifetimes: () => void;
  handleGatewayEvent: (event: DashboardGatewayEvent) => void;
}

let eventSequence = 0;

function nextEventId(prefix: string): string {
  eventSequence += 1;
  return `${prefix}-${Date.now()}-${eventSequence}`;
}

function alertLevel(severity: string): ThreatLevel {
  if (severity === 'critical') return 'red';
  if (severity === 'high') return 'orange';
  if (severity === 'medium') return 'yellow';
  return 'green';
}

function addEvent(
  snapshot: DashboardSnapshot,
  event: DashboardSnapshot['events'][number],
): DashboardSnapshot['events'] {
  return [event, ...snapshot.events].slice(0, 50);
}

export const useDashboardStore = create<DashboardState>((set, get) => ({
  snapshot: mockDashboardSnapshot,
  blocklist: mockBlocklist.data,
  logs: mockLogs.data,
  loading: false,
  error: null,
  chatbotLoading: false,
  chatbotError: null,
  dataMode: 'mock',
  offline: false,
  fetchDashboard: async () => {
    set({ loading: true, error: null });
    try {
      const [summary, sessions, devices, topology, heatmap] = await Promise.all([
        gatewayApi.fetchDashboardSummary(),
        gatewayApi.fetchSessions(),
        gatewayApi.fetchDevices(),
        gatewayApi.fetchTopology(),
        gatewayApi.fetchHeatmap(),
      ]);
      const logs = hasStoredAuthToken() ? await gatewayApi.fetchLogs() : null;
      const responses = [summary, sessions, devices, topology, heatmap, ...(logs ? [logs] : [])];
      const offline = responses.some((result) => result.offline);
      const usingMockData = responses.some((result) => result.source === 'mock');
      const actions = logs
        ? mapGatewayLogsToActions(logs.payload.data)
        : usingMockData
          ? mockActions.slice(0, ACTION_LOG_BUFFER_SIZE)
          : [];
      set({
        snapshot: mapGatewayDashboard(
          summary.payload.data,
          sessions.payload.data,
          devices.payload.data,
          topology.payload.data,
          heatmap.payload.data,
          responses.every((result) => result.source === 'live'),
          actions,
        ),
        logs: logs?.payload.data ?? (usingMockData ? mockLogs.data : []),
        dataMode: usingMockData ? 'mock' : 'live',
        offline,
        loading: false,
      });
    } catch (error) {
      set({
        error: error instanceof Error ? error.message : 'Gateway request failed.',
        loading: false,
      });
    }
  },
  fetchChatbotData: async () => {
    set({ chatbotLoading: true, chatbotError: null });
    await get().fetchDashboard();
    const dashboardError = get().error;
    if (dashboardError) {
      set({ chatbotError: dashboardError, chatbotLoading: false });
      return;
    }
    try {
      const blocklist = await gatewayApi.fetchBlocklist();
      const current = get();
      set({
        blocklist: blocklist.payload.data,
        dataMode: current.dataMode === 'mock'
          || blocklist.source === 'mock'
          ? 'mock'
          : 'live',
        offline: current.offline || blocklist.offline,
        chatbotLoading: false,
      });
    } catch (error) {
      set({
        chatbotError: error instanceof Error ? error.message : 'Gateway request failed.',
        chatbotLoading: false,
      });
    }
  },
  tickKeyLifetimes: () => {
    set((state) => {
      let changed = false;
      const sessions = state.snapshot.sessions.map((session) => {
        if (session.status.toLowerCase() !== 'active' || session.keyLifetimeRemaining <= 0) {
          return session;
        }
        changed = true;
        return { ...session, keyLifetimeRemaining: session.keyLifetimeRemaining - 1 };
      });
      return changed
        ? { snapshot: { ...state.snapshot, sessions } }
        : state;
    });
  },
  handleGatewayEvent: (event) => {
    set((state) => {
      const snapshot = state.snapshot;

      switch (event.type) {
        case 'summary_update': {
          const payload = event.payload;
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              summary: {
                ...snapshot.summary,
                total_sessions: payload.total_sessions,
                active_sessions: payload.active_sessions,
                blocked_ips: payload.blocked_ips,
                avg_threat_score: payload.avg_threat,
                max_threat_score: payload.max_threat,
                system_level: getThreatLevelFromScore(payload.max_threat),
              },
              status: { ...snapshot.status, gatewayOnline: true },
            },
          };
        }
        case 'threat_update': {
          const payload = event.payload;
          const currentSession = snapshot.sessions.find(
            (session) => session.sessionId === payload.session_id,
          );
          const updatedSessions = snapshot.sessions.map((session) =>
            session.sessionId === payload.session_id
              ? {
                ...session,
                threatScore: payload.threat_score,
                level: payload.level,
                attackLabel: payload.attack_label,
                threatHistory: [...session.threatHistory, payload.threat_score].slice(-60),
              }
              : session,
          );
          const level = payload.level;
          const point = {
            time: new Date().toLocaleTimeString(),
            score: payload.threat_score,
            events: 1,
          };
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              summary: {
                ...snapshot.summary,
                max_threat_score: Math.max(snapshot.summary.max_threat_score, payload.threat_score),
                max_threat_session: payload.threat_score >= snapshot.summary.max_threat_score
                  ? payload.session_id
                  : snapshot.summary.max_threat_session,
                system_level: getThreatLevelFromScore(
                  Math.max(snapshot.summary.max_threat_score, payload.threat_score),
                ),
              },
              sessions: updatedSessions,
              heatmap: snapshot.heatmap.map((point) =>
                currentSession
                  && (point.device_id === currentSession.source
                    || point.device_id === currentSession.target)
                  ? { ...point, avg_threat: Math.max(point.avg_threat, payload.threat_score) }
                  : point,
              ),
              threatHistory: [...snapshot.threatHistory, point].slice(-60),
              events: addEvent(snapshot, {
                id: nextEventId(payload.session_id),
                type: payload.attack_label ?? 'threat',
                level,
                source: currentSession?.source ?? 'unknown',
                target: currentSession?.target ?? 'unknown',
                score: payload.threat_score,
                timestamp: new Date().toISOString(),
                description: payload.attack_label
                  ? `${payload.attack_label} detected for session ${payload.session_id}`
                  : `Threat score updated for session ${payload.session_id}`,
              }),
            },
          };
        }
        case 'session_created': {
          const payload = event.payload;
          const exists = snapshot.sessions.some(
            (session) => session.sessionId === payload.session_id,
          );
          const topology = snapshot.topology.map((node) =>
            !exists && (node.id === payload.source || node.id === payload.target)
              ? { ...node, sessions: node.sessions + 1, status: 'online' }
              : node,
          );
          for (const id of [payload.source, payload.target]) {
            if (!topology.some((node) => node.id === id)) {
              topology.push({
                id,
                type: 'device',
                status: 'online',
                sessions: 1,
              });
            }
          }
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              summary: {
                ...snapshot.summary,
                total_sessions: snapshot.summary.total_sessions + (exists ? 0 : 1),
                active_sessions: snapshot.summary.active_sessions + (exists ? 0 : 1),
              },
              sessions: exists ? snapshot.sessions : [
                ...snapshot.sessions,
                {
                  sessionId: payload.session_id,
                  source: payload.source,
                  target: payload.target,
                  createdAt: new Date().toISOString(),
                  expiresAt: '',
                  status: 'active',
                  duration: 0,
                  rotationCount: 0,
                  keyLifetimeRemaining: 0,
                  keyLifetimeTotal: 0,
                  threatScore: 0,
                  level: 'green',
                  attackLabel: null,
                  threatHistory: [],
                },
              ],
              topology,
              connections: snapshot.connections.some(
                (connection) => connection.session_id === payload.session_id,
              )
                ? snapshot.connections
                : [...snapshot.connections, {
                  source: payload.source,
                  target: payload.target,
                  session_id: payload.session_id,
                  threat_score: 0,
                  level: 'green',
                  attack_label: null,
                }],
            },
          };
        }
        case 'session_terminated': {
          const payload = event.payload;
          const terminated = snapshot.sessions.find(
            (session) => session.sessionId === payload.session_id,
          );
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              summary: {
                ...snapshot.summary,
                active_sessions: Math.max(0, snapshot.summary.active_sessions - (terminated ? 1 : 0)),
              },
              sessions: snapshot.sessions.filter(
                (session) => session.sessionId !== payload.session_id,
              ),
              topology: terminated
                ? snapshot.topology.map((node) =>
                  node.id === terminated.source || node.id === terminated.target
                    ? { ...node, sessions: Math.max(0, node.sessions - 1) }
                    : node,
                )
                : snapshot.topology,
              connections: terminated
                ? snapshot.connections.filter(
                  (connection) => connection.session_id !== payload.session_id,
                )
                : snapshot.connections,
            },
          };
        }
        case 'key_rotated': {
          const payload = event.payload;
          const expiry = Date.parse(payload.new_expiry);
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              sessions: snapshot.sessions.map((session) =>
                session.sessionId === payload.session_id
                  ? {
                    ...session,
                    rotationCount: session.rotationCount + 1,
                    expiresAt: payload.new_expiry,
                    keyLifetimeRemaining: Number.isNaN(expiry)
                      ? session.keyLifetimeRemaining
                      : Math.max(0, Math.round((expiry - Date.now()) / 1000)),
                    keyLifetimeTotal: Number.isNaN(expiry)
                      ? session.keyLifetimeTotal
                      : Math.max(
                        session.keyLifetimeTotal,
                        Math.max(0, Math.round((expiry - Date.now()) / 1000)),
                      ),
                  }
                  : session,
              ),
            },
          };
        }
        case 'ip_blocked': {
          const payload = event.payload;
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              summary: {
                ...snapshot.summary,
                blocked_ips: snapshot.summary.blocked_ips + 1,
              },
              devices: snapshot.devices.map((device) =>
                device.id === payload.ip ? { ...device, isBlocked: true, status: 'blocked' } : device,
              ),
            },
          };
        }
        case 'action_executed': {
          const payload = event.payload;
          const target = payload.ip || payload.device_id || payload.session_id;
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              summary: {
                ...snapshot.summary,
                actions_taken: snapshot.summary.actions_taken + 1,
              },
              actions: [{
                id: nextEventId(payload.action_type),
                type: payload.action_type,
                target,
                severity: payload.success ? 'low' as const : 'high' as const,
                status: payload.success ? 'complete' as const : 'failed' as const,
                summary: payload.reason,
              }, ...snapshot.actions].slice(0, ACTION_LOG_BUFFER_SIZE),
            },
          };
        }
        case 'admin_alert': {
          const payload = event.payload;
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              events: addEvent(snapshot, {
                id: nextEventId('alert'),
                type: 'admin_alert',
                level: alertLevel(payload.severity),
                source: payload.session_id,
                target: 'admin',
                score: 0,
                timestamp: new Date().toISOString(),
                description: payload.message,
              }),
            },
          };
        }
        case 'health_check': {
          const payload = event.payload;
          return {
            dataMode: 'live',
            offline: false,
            snapshot: {
              ...snapshot,
              summary: {
                ...snapshot.summary,
                active_sessions: payload.sessions,
                ml_status: payload.ml_service,
                entropy_status: payload.entropy_pool,
              },
              status: {
                ...snapshot.status,
                status: payload.ml_service === 'operational' && payload.entropy_pool === 'connected'
                  ? 'ok'
                  : 'degraded',
                gatewayOnline: true,
                mlStatus: payload.ml_service,
                entropyStatus: payload.entropy_pool,
              },
            },
          };
        }
      }
    });
  },
}));
