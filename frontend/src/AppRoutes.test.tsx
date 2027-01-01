import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import AppRoutes from './AppRoutes';

vi.mock('./App', () => ({
  default: ({ dashboardEffects }: { dashboardEffects?: boolean }) => (
    <>
      Public dashboard
      {dashboardEffects ? <canvas className="dashboard-airspace-canvas" /> : null}
    </>
  ),
}));

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

let root: ReturnType<typeof createRoot> | undefined;
let container: HTMLDivElement | undefined;

afterEach(() => {
  if (root) act(() => root?.unmount());
  root = undefined;
  container?.remove();
  container = undefined;
  window.history.replaceState({}, '', '/');
});

describe.each(['/', '/dashboard'])('public dashboard route %s', (path) => {
  it('mounts the public dashboard', async () => {
    window.history.replaceState({}, '', path);
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root?.render(<AppRoutes />);
    });

    expect(container.textContent).toBe('Public dashboard');
    if (path === '/dashboard') {
      expect(container.querySelector('.dashboard-airspace-canvas')).not.toBeNull();
    } else {
      expect(container.querySelector('.dashboard-airspace-canvas')).toBeNull();
    }
  });
});
