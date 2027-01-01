import { useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import RequireAuth from './components/RequireAuth';
import AdminLogin from './pages/AdminLogin';
import { AUTH_EXPIRED_EVENT } from './services/auth';
import App from './App';

function RouteEvents() {
  const navigate = useNavigate();

  useEffect(() => {
    const onExpired = () => navigate('/admin/login', { replace: true });
    window.addEventListener(AUTH_EXPIRED_EVENT, onExpired);
    return () => window.removeEventListener(AUTH_EXPIRED_EVENT, onExpired);
  }, [navigate]);

  return (
    <Routes>
      <Route path="/" element={<App />} />
      <Route path="/dashboard" element={<App dashboardEffects />} />
      <Route path="/admin/login" element={<AdminLogin />} />
      <Route path="/admin" element={<RequireAuth />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

function AppRoutes() {
  return (
    <BrowserRouter>
      <RouteEvents />
    </BrowserRouter>
  );
}

export default AppRoutes;
