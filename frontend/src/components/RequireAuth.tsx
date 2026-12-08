import { useEffect, useState } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { getAuthSession } from '../services/auth';
import AdminPage from '../pages/AdminPage';

function RequireAuth() {
  const location = useLocation();
  const [session, setSession] = useState(getAuthSession);

  useEffect(() => {
    if (!session) return undefined;
    const remaining = Math.max(0, session.expiresAt - Date.now());
    const timer = window.setTimeout(() => setSession(getAuthSession()), remaining);
    return () => window.clearTimeout(timer);
  }, [session]);

  return session
    ? <AdminPage />
    : <Navigate to="/admin/login" replace state={{ from: location }} />;
}

export default RequireAuth;
