import { lazy, Suspense } from 'react';
import { useNavigate } from 'react-router-dom';
import { clearAuthSession } from '../services/auth';
import AdminChatPanel from '../components/AdminChatPanel';

const TerminalConsole = lazy(() => import('../components/TerminalConsole'));

function AdminPage() {
  const navigate = useNavigate();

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
        <Suspense fallback={<p className="text-sm text-slate-400" role="status">Loading admin terminal…</p>}>
          <TerminalConsole />
        </Suspense>
        <AdminChatPanel />
      </section>
    </main>
  );
}

export default AdminPage;
