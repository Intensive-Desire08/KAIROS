import { useEffect, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import type { AdminLoginRequest } from '../types';
import { adminLogin, isMockMode } from '../services/api';
import {
  getLoginRateLimit,
  recordLoginAttempt,
  saveAuthSession,
} from '../services/auth';

function AdminLogin() {
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [message, setMessage] = useState('');
  const [rateLimit, setRateLimit] = useState(getLoginRateLimit());
  const [submitting, setSubmitting] = useState(false);
  const [mockAuthentication, setMockAuthentication] = useState(isMockMode);

  useEffect(() => {
    if (rateLimit.allowed) return undefined;
    const timer = window.setInterval(() => setRateLimit(getLoginRateLimit()), 1000);
    return () => window.clearInterval(timer);
  }, [rateLimit.allowed]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const currentLimit = getLoginRateLimit();
    setRateLimit(currentLimit);
    if (!currentLimit.allowed) {
      setMessage(`Too many attempts. Try again in ${currentLimit.retryAfterSeconds} seconds.`);
      return;
    }

    recordLoginAttempt();
    setRateLimit(getLoginRateLimit());
    setMessage('');
    setSubmitting(true);
    const credentials: AdminLoginRequest = { username, password };
    try {
      const result = await adminLogin(credentials);
      setMockAuthentication(result.source === 'mock');
      if (result.payload.status === 'error') {
        setMessage(result.payload.message);
        return;
      }
      saveAuthSession(result.payload.token, result.payload.expires_in);
      navigate('/admin', { replace: true });
    } catch {
      setMessage('Login failed. Check the gateway connection and try again.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-950 px-6 text-slate-100">
      <section className="w-full max-w-md space-y-6 border border-slate-800 bg-slate-900/80 p-8 shadow-xl">
        <div>
          <p className="text-xs uppercase tracking-[0.32em] text-cyan-300">KAIROS</p>
          <h1 className="mt-2 text-2xl font-semibold">Administrator login</h1>
          <p className="mt-2 text-sm text-slate-400">Sign in to access administrator controls.</p>
        </div>
        {mockAuthentication ? (
          <p className="border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">
            Mock mode: authentication is simulated with a development-only credential.
          </p>
        ) : null}
        <form className="space-y-4" onSubmit={(event) => void handleSubmit(event)}>
          <label className="block space-y-1 text-sm text-slate-300">
            <span>Username</span>
            <input
              autoComplete="username"
              className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              onChange={(event) => setUsername(event.target.value)}
              required
              value={username}
            />
          </label>
          <label className="block space-y-1 text-sm text-slate-300">
            <span>Password</span>
            <input
              autoComplete="current-password"
              className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              onChange={(event) => setPassword(event.target.value)}
              required
              type="password"
              value={password}
            />
          </label>
          {rateLimit.allowed ? null : (
            <p className="text-sm text-amber-300" role="alert">
              Too many login attempts. Try again in {rateLimit.retryAfterSeconds} seconds.
            </p>
          )}
          {message ? <p className="text-sm text-rose-300" role="alert">{message}</p> : null}
          <button
            className="w-full bg-cyan-500 px-4 py-2 font-semibold text-slate-950 disabled:cursor-not-allowed disabled:opacity-50"
            disabled={submitting || !rateLimit.allowed}
            type="submit"
          >
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </section>
    </main>
  );
}

export default AdminLogin;
