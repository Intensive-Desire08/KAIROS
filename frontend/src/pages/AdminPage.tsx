import { useNavigate } from 'react-router-dom';
import { clearAuthSession } from '../services/auth';

function AdminPage() {
  const navigate = useNavigate();

  function logout() {
    clearAuthSession();
    navigate('/admin/login', { replace: true });
  }

  return (
    <main className="min-h-screen bg-slate-950 px-6 py-10 text-slate-100">
      <section className="mx-auto max-w-3xl border border-slate-800 bg-slate-900/80 p-8">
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
        <p className="mt-6 text-slate-400">Administrator controls will be available here.</p>
      </section>
    </main>
  );
}

export default AdminPage;
