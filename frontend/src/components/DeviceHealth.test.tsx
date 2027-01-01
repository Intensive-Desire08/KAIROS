import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockDashboardSnapshot } from '../mockData';
import DeviceHealth from './DeviceHealth';

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

let root: Root | undefined;
let container: HTMLDivElement | undefined;

afterEach(() => {
  if (root) act(() => root?.unmount());
  root = undefined;
  container?.remove();
  container = undefined;
  vi.useRealTimers();
});

function mount(): void {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
}

function rows(): HTMLTableRowElement[] {
  return Array.from(container?.querySelectorAll('tbody tr') ?? []);
}

describe('DeviceHealth', () => {
  it('marks a device offline only after 60 seconds without a heartbeat', async () => {
    vi.useFakeTimers();
    const now = Date.now();
    vi.setSystemTime(now);
    mount();
    const [device] = mockDashboardSnapshot.devices;
    if (!device) throw new Error('Mock device is missing');
    const liveDevice = { ...device, status: 'online', lastSeen: new Date(now).toISOString() };

    await act(async () => {
      root?.render(
        <DeviceHealth devices={[liveDevice]} sessions={mockDashboardSnapshot.sessions} />,
      );
    });
    expect(rows()[0]?.textContent).toContain('Online');

    act(() => {
      vi.advanceTimersByTime(60_000);
    });
    expect(rows()[0]?.textContent).toContain('Online');
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(rows()[0]?.textContent).toContain('Offline');
    expect(rows()[0]?.textContent).toContain('1m ago');
  });

  it('sorts devices and opens details with only the key fingerprint and related sessions', async () => {
    mount();
    const [device, secondDevice] = mockDashboardSnapshot.devices;
    if (!device || !secondDevice) throw new Error('Mock devices are missing');
    const lowActivity = { ...device, activeSessions: 1 };
    const highActivity = { ...secondDevice, activeSessions: 5 };

    await act(async () => {
      root?.render(
        <DeviceHealth
          devices={[highActivity, lowActivity]}
          sessions={mockDashboardSnapshot.sessions}
        />,
      );
    });
    const sortButton = Array.from(container?.querySelectorAll('button') ?? [])
      .find((button) => button.getAttribute('aria-label') === 'Sort by Active sessions');
    await act(async () => {
      sortButton?.click();
    });
    expect(rows()[0]?.cells[0]?.textContent).toBe(lowActivity.id);

    const row = rows().find((item) => item.textContent?.includes(device.id));
    await act(async () => {
      row?.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    });
    const dialog = container?.querySelector('[role="dialog"]');
    expect(dialog?.textContent).toContain(device.publicKeyFingerprint);
    expect(dialog?.textContent).toContain(mockDashboardSnapshot.sessions[0]?.sessionId);
    expect(dialog?.textContent).not.toContain('BEGIN PUBLIC KEY');
  });
});
