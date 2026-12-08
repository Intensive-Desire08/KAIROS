import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, describe, expect, it } from 'vitest';
import RequireAuth from '../components/RequireAuth';
import { getAuthSession, saveAuthSession } from './auth';
import { MOCK_ADMIN_CREDENTIALS, mockAdminLogin } from './mock';

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

let root: ReturnType<typeof createRoot> | undefined;
let container: HTMLDivElement | undefined;

afterEach(() => {
  if (root) act(() => root?.unmount());
  root = undefined;
  container?.remove();
  container = undefined;
  localStorage.clear();
});

function LocationPath() {
  const { pathname } = useLocation();
  return <p>{pathname}</p>;
}

describe('admin authentication', () => {
  it('redirects unauthenticated visits to the admin login route', async () => {
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root?.render(
        <MemoryRouter initialEntries={['/admin']}>
          <Routes>
            <Route path="/admin" element={<RequireAuth />} />
            <Route path="/admin/login" element={<LocationPath />} />
          </Routes>
        </MemoryRouter>,
      );
    });

    expect(container.textContent).toBe('/admin/login');
  });

  it('clears a token as soon as its stored expiry has passed', () => {
    saveAuthSession(crypto.randomUUID(), 1);
    localStorage.setItem('kairos_admin_expires_at', String(Date.now() - 1));

    expect(getAuthSession()).toBeNull();
    expect(localStorage.getItem('kairos_admin_token')).toBeNull();
    expect(localStorage.getItem('kairos_admin_expires_at')).toBeNull();
  });

  it('accepts only the mock service development credential', () => {
    expect(mockAdminLogin(MOCK_ADMIN_CREDENTIALS).status).toBe('success');
    expect(mockAdminLogin({
      username: crypto.randomUUID(),
      password: crypto.randomUUID(),
    }).status).toBe('error');
  });
});
