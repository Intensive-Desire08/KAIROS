import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockDashboardSnapshot } from '../mockData';
import SessionTable from './SessionTable';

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

describe('SessionTable', () => {
  it('shows required sortable session data, expiry state and session details', async () => {
    mount();
    const [session, secondSession] = mockDashboardSnapshot.sessions;
    if (!session || !secondSession) throw new Error('Mock sessions are missing');
    const expiringSession = { ...session, keyLifetimeRemaining: 20 };

    await act(async () => {
      root?.render(
        <SessionTable
          sessions={[expiringSession, secondSession]}
          devices={mockDashboardSnapshot.devices}
        />,
      );
    });

    expect(container?.textContent).toContain('Threat score');
    expect(container?.textContent).toContain('Attack label');
    expect(container?.textContent).toContain('Key rotations');
    expect(container?.textContent).toContain('Duration');
    expect(container?.textContent).toContain('Expiring in 20s');
    expect(container?.querySelector('[role="progressbar"]')).not.toBeNull();

    const row = rows().find((item) => item.textContent?.includes(session.sessionId));
    await act(async () => {
      row?.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    });
    const dialog = container?.querySelector('[role="dialog"]');
    expect(dialog?.textContent).toContain('Threat history');
    expect(dialog?.textContent).toContain('DOS');
    expect(dialog?.textContent).toContain('drone');
    expect(dialog?.textContent).toContain('0.02 → 0.05 → 0.12 → 0.78 → 0.65');
  });

  it('sorts by threat score and briefly highlights newly added sessions', async () => {
    vi.useFakeTimers();
    mount();
    const [session, secondSession] = mockDashboardSnapshot.sessions;
    if (!session || !secondSession) throw new Error('Mock sessions are missing');

    await act(async () => {
      root?.render(
        <SessionTable
          sessions={[session, secondSession]}
          devices={mockDashboardSnapshot.devices}
        />,
      );
    });
    const sortButton = Array.from(container?.querySelectorAll('button') ?? [])
      .find((button) => button.getAttribute('aria-label') === 'Sort by Threat score');
    await act(async () => {
      sortButton?.click();
    });
    await act(async () => {
      sortButton?.click();
    });
    expect(rows()[0]?.cells[2]?.textContent).toBe('0.78');

    await act(async () => {
      root?.render(
        <SessionTable sessions={[session]} devices={mockDashboardSnapshot.devices} />,
      );
    });
    await act(async () => {
      root?.render(
        <SessionTable
          sessions={[session, secondSession]}
          devices={mockDashboardSnapshot.devices}
        />,
      );
    });
    const addedRow = rows().find((row) => row.textContent?.includes(secondSession.sessionId));
    expect(addedRow?.className).toContain('animate-pulse');

    act(() => {
      vi.advanceTimersByTime(2000);
    });
    const settledRow = rows().find((row) => row.textContent?.includes(secondSession.sessionId));
    expect(settledRow?.className).not.toContain('animate-pulse');
  });
});
