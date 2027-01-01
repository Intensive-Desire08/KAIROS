import { lazy, Suspense, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { clearAuthSession, getAuthSession } from '../services/auth';
import AdminChatPanel from '../components/AdminChatPanel';

const TerminalConsole = lazy(() => import('../components/TerminalConsole'));
const SESSION_WARNING_MS = 5 * 60 * 1000;

function AdminPage() {
  const navigate = useNavigate();
  const [expiresAt] = useState(() => getAuthSession()?.expiresAt ?? null);
  const [remainingMs, setRemainingMs] = useState<number | null>(() =>
    expiresAt === null ? null : expiresAt - Date.now());

  useEffect(() => {
    if (expiresAt === null) return undefined;
    const updateRemaining = () => setRemainingMs(expiresAt - Date.now());
    updateRemaining();
    const interval = window.setInterval(updateRemaining, 1000);
    return () => window.clearInterval(interval);
  }, [expiresAt]);

  function logout() {
    clearAuthSession();
    navigate('/admin/login', { replace: true });
  }

  return (
    <main className="min-h-screen bg-slate-950 px-6 py-10 text-slate-100">
      <section className="mx-auto max-w-5xl space-y-6 border border-slate-800 bg-slate-900/80 p-8">
        <div className="flex items-center justify-between gap-4">
          <div>
            <p className="text-xs uppercase tracking-[0.32em] text-cyan-300">KAIROS</p>
            <h1 className="mt-2 text-2xl font-semibold">Administrator</h1>
          </div>
          <button
            className="border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800"
            onClick={logout}
            type="button"
          >
            Log out
          </button>
        </div>
        {remainingMs !== null && remainingMs > 0 && remainingMs <= SESSION_WARNING_MS ? (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-200"
          >
            <span>Your session will expire soon. Please save your work.</span>
            <button
              className="border border-amber-400/50 px-3 py-1.5 font-medium hover:bg-amber-500/10"
              onClick={logout}
              type="button"
            >
              Log in again
            </button>
          </div>
        ) : null}
        <Suspense fallback={<p className="text-sm text-slate-400" role="status">Loading admin terminal…</p>}>
          <TerminalConsole />
        </Suspense>
        <AdminChatPanel />
      </section>
    </main>
  );
}

export default AdminPage;
