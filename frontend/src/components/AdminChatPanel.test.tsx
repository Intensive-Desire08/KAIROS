import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { GatewayResult } from '../services/api';
import type { RotateKeysResponse, UnblockIpResponse } from '../types';
import { mockSessions } from '../services/mock';
import { useDashboardStore } from '../store/dashboardStore';
import AdminChatPanel from './AdminChatPanel';

const apiMock = vi.hoisted(() => ({
  rotateKeys: vi.fn(),
  rotateSessionKey: vi.fn(),
  unblockIp: vi.fn(),
}));

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/api')>();
  return {
    ...actual,
    rotateKeys: apiMock.rotateKeys,
    rotateSessionKey: apiMock.rotateSessionKey,
    unblockIp: apiMock.unblockIp,
  };
});

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

let root: ReturnType<typeof createRoot> | undefined;
let container: HTMLDivElement | undefined;

function result<T>(payload: T): GatewayResult<T> {
  return { payload, source: 'mock', offline: false };
}

async function renderPanel(): Promise<void> {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  await act(async () => {
    root?.render(<AdminChatPanel />);
  });
}

function button(name: string): HTMLButtonElement {
  const resultButton = Array.from(container?.querySelectorAll('button') ?? [])
    .find((candidate) => candidate.textContent?.includes(name));
  if (!resultButton) throw new Error(`Button not found: ${name}`);
  return resultButton;
}

async function click(element: HTMLButtonElement): Promise<void> {
  await act(async () => {
    element.click();
  });
}

async function send(text: string): Promise<void> {
  const input = container?.querySelector<HTMLInputElement>('#admin-chatbot-query');
  if (!input) throw new Error('Chat input is not rendered');
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    setter?.call(input, text);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await click(button('Send'));
}

beforeEach(() => {
  vi.clearAllMocks();
  useDashboardStore.setState({
    chatbotLoading: false,
    chatbotError: null,
    dataMode: 'mock',
    offline: false,
    fetchChatbotData: vi.fn(async () => {}),
  });
  apiMock.rotateKeys.mockResolvedValue(result<RotateKeysResponse>({
    status: 'success',
    message: 'Keys rotated.',
    rotated: [],
  }));
  apiMock.rotateSessionKey.mockResolvedValue(result<RotateKeysResponse>({
    status: 'success',
    message: 'Session key rotated.',
    rotated: ['sess_1'],
  }));
  apiMock.unblockIp.mockResolvedValue(result<UnblockIpResponse>({
    status: 'success',
    message: 'IP unblocked.',
    ip: '192.168.1.100',
  }));
});

afterEach(() => {
  if (root) act(() => root?.unmount());
  root = undefined;
  container?.remove();
  container = undefined;
});

describe('admin chatbot actions', () => {
  it('does not call unblock until a separate confirmation reply', async () => {
    await renderPanel();
    await click(button('Admin chatbot'));

    await send('Unblock IP 192.168.1.100');
    expect(apiMock.unblockIp).not.toHaveBeenCalled();
    expect(container?.textContent).toContain('Reply CONFIRM');

    await send('confirm');
    expect(apiMock.unblockIp).toHaveBeenCalledWith('192.168.1.100');
    expect(container?.textContent).toContain('[MOCK] IP unblocked.');
  });

  it('does not call key rotation until a separate confirmation reply', async () => {
    await renderPanel();
    await click(button('Admin chatbot'));
    const sessionId = mockSessions.data[0]?.session_id;
    if (!sessionId) throw new Error('Mock test session is missing');

    await send(`Rotate keys for session ${sessionId}`);
    expect(apiMock.rotateSessionKey).not.toHaveBeenCalled();

    await send('cancel');
    expect(apiMock.rotateSessionKey).not.toHaveBeenCalled();

    await send(`Rotate keys for session ${sessionId}`);
    await send('yes');
    expect(apiMock.rotateSessionKey).toHaveBeenCalledWith(sessionId);
  });
});
