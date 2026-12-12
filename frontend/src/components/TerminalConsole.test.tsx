import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  fetchBlocklist,
  fetchDashboardSummary,
  fetchDevices,
  fetchLogs,
  fetchSessions,
  rotateKeys,
  unblockIp,
} from '../services/api';
import type { GatewayResult } from '../services/api';
import type {
  BlocklistResponse,
  DevicesResponse,
  LogsResponse,
  RotateKeysResponse,
  SessionsResponse,
  UnblockIpResponse,
} from '../types';
import {
  mockDashboardSummary,
  mockDevices,
  mockLogs,
  mockSessions,
} from '../services/mock';
import TerminalConsole from './TerminalConsole';

const terminalMock = vi.hoisted(() => ({
  options: {} as Record<string, unknown>,
  clear: vi.fn(),
  dispose: vi.fn(),
  open: vi.fn(),
  writeln: vi.fn(),
}));

const apiMock = vi.hoisted(() => ({
  fetchBlocklist: vi.fn(),
  fetchDashboardSummary: vi.fn(),
  fetchDevices: vi.fn(),
  fetchLogs: vi.fn(),
  fetchSessions: vi.fn(),
  rotateKeys: vi.fn(),
  unblockIp: vi.fn(),
}));

vi.mock('xterm', () => ({
  Terminal: class {
    constructor(options: unknown) {
      terminalMock.options = options as Record<string, unknown>;
    }

    clear = terminalMock.clear;
    dispose = terminalMock.dispose;
    open = terminalMock.open;
    writeln = terminalMock.writeln;
  },
}));

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/api')>();
  return {
    ...actual,
    fetchBlocklist: apiMock.fetchBlocklist,
    fetchDashboardSummary: apiMock.fetchDashboardSummary,
    fetchDevices: apiMock.fetchDevices,
    fetchLogs: apiMock.fetchLogs,
    fetchSessions: apiMock.fetchSessions,
    isMockMode: true,
    rotateKeys: apiMock.rotateKeys,
    unblockIp: apiMock.unblockIp,
  };
});

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

let root: ReturnType<typeof createRoot> | undefined;
let container: HTMLDivElement | undefined;

const blocklist: BlocklistResponse = {
  status: 'success',
  data: [{
    ip: '192.0.2.10',
    reason: 'DOS detected',
    blocked_at: '2026-09-05T14:28:15Z',
    expires_at: '2026-09-05T16:28:15Z',
    session_id: 'session-1',
    source_device: 'device-1',
  }],
};

function result<T>(payload: T): GatewayResult<T> {
  return { payload, source: 'mock', offline: false };
}

async function renderConsole(): Promise<void> {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  await act(async () => {
    root?.render(<TerminalConsole />);
  });
}

function findButton(name: string): HTMLButtonElement {
  const button = Array.from(container?.querySelectorAll('button') ?? [])
    .find((candidate) => candidate.textContent?.trim() === name);
  if (!button) throw new Error(`Button not found: ${name}`);
  return button;
}

async function click(button: HTMLButtonElement): Promise<void> {
  await act(async () => {
    button.click();
  });
}

afterEach(() => {
  if (root) act(() => root?.unmount());
  root = undefined;
  container?.remove();
  container = undefined;
  vi.unstubAllGlobals();
});

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(fetchBlocklist).mockResolvedValue(result(blocklist));
  vi.mocked(fetchDashboardSummary).mockResolvedValue(result(mockDashboardSummary));
  vi.mocked(fetchDevices).mockResolvedValue(result<DevicesResponse>({
    status: 'success',
    data: [{
      device_id: 'device-1',
      type: 'sensor',
      registered_at: '2026-09-05T14:00:00Z',
      last_seen: '2026-09-05T14:30:15Z',
      active_sessions: 2,
      status: 'online',
      is_blocked: false,
      rate_limit: 100,
    }],
  }));
  vi.mocked(fetchLogs).mockResolvedValue(result<LogsResponse>(mockLogs));
  vi.mocked(fetchSessions).mockResolvedValue(result<SessionsResponse>(mockSessions));
  vi.mocked(rotateKeys).mockResolvedValue(result<RotateKeysResponse>({
    status: 'success',
    message: 'Keys rotated.',
    rotated: ['session-1'],
  }));
  vi.mocked(unblockIp).mockResolvedValue(result<UnblockIpResponse>({
    status: 'success',
    message: 'IP unblocked.',
    ip: '192.0.2.10',
  }));
});

describe('admin terminal', () => {
  it('uses xterm as read-only output and tags mock API output', async () => {
    await renderConsole();

    expect(terminalMock.options).toMatchObject({ disableStdin: true, scrollback: 1000 });
    expect(container?.textContent).not.toContain('gateway status --live');
    await click(findButton('View Devices'));

    expect(fetchDevices).toHaveBeenCalledOnce();
    expect(terminalMock.writeln.mock.calls.flat().join('\n')).toContain('[MOCK] device-1 | online');
  });

  it('requires choosing and confirming a listed IP before unblocking it', async () => {
    await renderConsole();
    await click(findButton('Unblock IP'));

    expect(fetchBlocklist).toHaveBeenCalledOnce();
    expect(unblockIp).not.toHaveBeenCalled();

    const select = container?.querySelector<HTMLSelectElement>('select[aria-label="IP to unblock"]');
    expect(select).not.toBeNull();
    if (!select) throw new Error('IP selection is not rendered');
    await act(async () => {
      select.value = '192.0.2.10';
      select.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await click(findButton('Confirm'));
    expect(unblockIp).toHaveBeenCalledWith('192.0.2.10');
    expect(terminalMock.writeln.mock.calls.flat().join('\n')).toContain('[MOCK] IP unblocked.');
  });

  it('requires confirmation before rotating all keys', async () => {
    await renderConsole();
    await click(findButton('Rotate All Keys'));

    expect(rotateKeys).not.toHaveBeenCalled();
    await click(findButton('Confirm'));

    expect(rotateKeys).toHaveBeenCalledOnce();
    expect(terminalMock.writeln.mock.calls.flat().join('\n'))
      .toContain('[MOCK] Sessions affected: 1');
  });

  it('prints API errors in the output terminal', async () => {
    vi.mocked(fetchDevices).mockRejectedValue(new Error('Gateway returned 503'));
    await renderConsole();
    await click(findButton('View Devices'));

    expect(terminalMock.writeln.mock.calls.flat().join('\n'))
      .toContain('[MOCK] ERROR: VIEW_DEVICES failed. Gateway returned 503');
  });

  it('generates a sourced report from dashboard APIs and exposes both downloads', async () => {
    await renderConsole();
    await click(findButton('Generate Report'));

    expect(fetchDashboardSummary).toHaveBeenCalledOnce();
    expect(fetchSessions).toHaveBeenCalledTimes(2);
    expect(fetchDevices).toHaveBeenCalledOnce();
    expect(fetchBlocklist).toHaveBeenCalledOnce();
    expect(fetchLogs).toHaveBeenCalledOnce();
    expect(terminalMock.writeln.mock.calls.flat().join('\n')).toContain('[MOCK] Data source: MOCK');
    expect(findButton('Download JSON')).toBeDefined();
    expect(findButton('Download TXT')).toBeDefined();
  });

  it('downloads the generated report as a Blob', async () => {
    const createObjectURL = vi.fn<(blob: Blob) => string>(() => 'blob:kairos-report');
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    const clickLink = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    await renderConsole();
    await click(findButton('Generate Report'));
    await click(findButton('Download JSON'));
    await click(findButton('Download TXT'));

    expect(createObjectURL).toHaveBeenCalledTimes(2);
    expect(createObjectURL.mock.calls[0]?.[0]).toBeInstanceOf(Blob);
    expect(clickLink).toHaveBeenCalledTimes(2);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:kairos-report');
    vi.unstubAllGlobals();
    clickLink.mockRestore();
  });
});
