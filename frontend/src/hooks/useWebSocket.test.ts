import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mockDashboardSnapshot } from '../mockData';
import { useDashboardStore } from '../store/dashboardStore';
import { useWebSocket } from './useWebSocket';

class FakeWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static instances: FakeWebSocket[] = [];

  readonly url: string;
  readyState = FakeWebSocket.CONNECTING;
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  onclose: ((event: Event) => void) | null = null;

  constructor(url: string) {
    this.url = url;
    FakeWebSocket.instances.push(this);
  }

  send(): void {}

  close(): void {
    this.readyState = FakeWebSocket.CLOSED;
    this.onclose?.(new Event('close'));
  }

  open(): void {
    this.readyState = FakeWebSocket.OPEN;
    this.onopen?.(new Event('open'));
  }

  message(data: unknown): void {
    this.onmessage?.({ data: JSON.stringify(data) });
  }
}

function HookRunner() {
  const status = useWebSocket();
  return status.reconnecting ? createElement('span', null, 'Reconnecting…') : null;
}

let root: Root | undefined;
let fetchDashboard: ReturnType<typeof vi.fn>;
const originalFetchDashboard = useDashboardStore.getState().fetchDashboard;

beforeEach(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  vi.useFakeTimers();
  vi.stubEnv('VITE_USE_MOCK', 'false');
  vi.stubEnv('VITE_GATEWAY_URL', 'https://gateway.example.test:3443/api');
  vi.stubGlobal('WebSocket', FakeWebSocket);
  FakeWebSocket.instances = [];
  fetchDashboard = vi.fn().mockResolvedValue(undefined);
  useDashboardStore.setState({
    snapshot: mockDashboardSnapshot,
    dataMode: 'mock',
    offline: false,
    fetchDashboard,
  });
  const container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(() => {
  if (root) {
    act(() => root?.unmount());
    root = undefined;
  }
  useDashboardStore.setState({ fetchDashboard: originalFetchDashboard });
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

async function renderHook(): Promise<void> {
  await act(async () => {
    root?.render(createElement(HookRunner));
  });
}

describe('useWebSocket', () => {
  it('connects to the configured gateway and updates dashboard panels for gateway events', async () => {
    await renderHook();
    const socket = FakeWebSocket.instances[0];
    expect(socket.url).toBe('wss://gateway.example.test:3443/ws');
    act(() => socket.open());

    act(() => {
      socket.message({
        type: 'summary_update',
        total_sessions: 9,
        active_sessions: 4,
        blocked_ips: 2,
        avg_threat: 0.3,
        max_threat: 0.8,
      });
      socket.message({
        type: 'threat_update',
        session_id: 'sess_20260905_1430_a3f2',
        threat_score: 0.92,
        level: 'red',
        attack_label: 'DOS',
      });
      socket.message({
        type: 'session_created',
        session_id: 'new-session',
        source: 'new-source',
        target: 'new-target',
      });
      socket.message({
        type: 'key_rotated',
        session_id: 'sess_20260905_1430_a3f2',
        new_expiry: new Date(Date.now() + 60000).toISOString(),
      });
      socket.message({
        type: 'ip_blocked',
        ip: '192.0.2.1',
        reason: 'suspicious traffic',
        expires_at: new Date(Date.now() + 60000).toISOString(),
      });
      socket.message({
        type: 'action_executed',
        action_type: 'rotate_key',
        session_id: 'new-session',
        device_id: 'new-source',
        ip: '',
        reason: 'threat response',
        success: true,
      });
      socket.message({
        event: 'admin_alert',
        payload: { severity: 'critical', message: 'Immediate review', session_id: 'new-session' },
      });
      socket.message({
        type: 'health_check',
        entropy_pool: 'connected',
        ml_service: 'operational',
        sessions: 3,
      });
    });

    const { snapshot } = useDashboardStore.getState();
    expect(snapshot.summary).toMatchObject({
      total_sessions: 10,
      active_sessions: 3,
      blocked_ips: 3,
      avg_threat_score: 0.3,
      max_threat_score: 0.92,
      actions_taken: mockDashboardSnapshot.summary.actions_taken + 1,
      ml_status: 'operational',
      entropy_status: 'connected',
    });
    expect(snapshot.sessions.find((session) => session.sessionId === 'new-session')).toMatchObject({
      source: 'new-source',
      target: 'new-target',
      status: 'active',
      level: 'green',
    });
    expect(snapshot.sessions.find((session) => session.sessionId === 'sess_20260905_1430_a3f2'))
      .toMatchObject({
        rotationCount: 4,
        threatScore: 0.92,
        level: 'red',
        attackLabel: 'DOS',
        threatHistory: [
          ...(mockDashboardSnapshot.sessions[0]?.threatHistory ?? []),
          0.92,
        ],
      });
    expect(snapshot.actions[0]).toMatchObject({ type: 'rotate_key', status: 'complete' });
    expect(snapshot.events[0]).toMatchObject({ type: 'admin_alert', level: 'red' });

    act(() => socket.message({
      type: 'session_terminated',
      session_id: 'new-session',
      reason: 'closed',
    }));
    expect(useDashboardStore.getState().snapshot.sessions)
      .not.toContainEqual(expect.objectContaining({ sessionId: 'new-session' }));
  });

  it('polls while disconnected and reconnects with increasing backoff', async () => {
    await renderHook();
    const firstSocket = FakeWebSocket.instances[0];
    expect(fetchDashboard).toHaveBeenCalledTimes(1);

    act(() => firstSocket.close());
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(FakeWebSocket.instances).toHaveLength(2);
    act(() => FakeWebSocket.instances[1].close());

    await act(async () => {
      vi.advanceTimersByTime(1999);
    });
    expect(FakeWebSocket.instances).toHaveLength(2);
    await act(async () => {
      vi.advanceTimersByTime(1);
    });
    expect(FakeWebSocket.instances).toHaveLength(3);

    await act(async () => {
      vi.advanceTimersByTime(2000);
    });
    expect(fetchDashboard).toHaveBeenCalledTimes(2);
    await act(async () => {
      vi.advanceTimersByTime(2000);
    });
    expect(fetchDashboard).toHaveBeenCalledTimes(2);
    await act(async () => {
      vi.advanceTimersByTime(3000);
    });
    expect(fetchDashboard).toHaveBeenCalledTimes(3);
  });

  it('does not open a socket in mock mode and continues using mock REST polling', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'true');
    await renderHook();

    expect(FakeWebSocket.instances).toHaveLength(0);
    expect(fetchDashboard).toHaveBeenCalledTimes(1);
    await act(async () => {
      vi.advanceTimersByTime(5000);
    });
    expect(fetchDashboard).toHaveBeenCalledTimes(2);
  });

  it('shows the reconnecting state after five consecutive failed attempts', async () => {
    await renderHook();

    for (const delay of [1000, 2000, 4000, 8000]) {
      act(() => FakeWebSocket.instances[FakeWebSocket.instances.length - 1].close());
      await act(async () => {
        vi.advanceTimersByTime(delay);
      });
    }
    act(() => FakeWebSocket.instances[FakeWebSocket.instances.length - 1].close());

    expect(document.body.lastElementChild?.textContent).toBe('Reconnecting…');
  });
});
