export interface AuthSession {
  token: string;
  expiresAt: number;
}

export const AUTH_EXPIRED_EVENT = 'kairos:auth-expired';
const TOKEN_KEY = 'kairos_admin_token';
const EXPIRY_KEY = 'kairos_admin_expires_at';
const LOGIN_ATTEMPTS_KEY = 'kairos_admin_login_attempts';
const LOGIN_WINDOW_MS = 5 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;

function clearSession(): void {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(EXPIRY_KEY);
}

export function saveAuthSession(token: string, expiresInSeconds: number): AuthSession {
  if (!token || !Number.isFinite(expiresInSeconds) || expiresInSeconds <= 0) {
    throw new Error('Invalid authentication session');
  }
  const session = { token, expiresAt: Date.now() + expiresInSeconds * 1000 };
  localStorage.setItem(TOKEN_KEY, session.token);
  localStorage.setItem(EXPIRY_KEY, String(session.expiresAt));
  return session;
}

export function getAuthSession(): AuthSession | null {
  const token = localStorage.getItem(TOKEN_KEY);
  const expiresAtValue = localStorage.getItem(EXPIRY_KEY);
  const expiresAt = expiresAtValue === null ? Number.NaN : Number(expiresAtValue);
  if (!token || !Number.isFinite(expiresAt)) {
    if (token || expiresAtValue) clearSession();
    return null;
  }
  if (expiresAt <= Date.now()) {
    clearSession();
    return null;
  }
  return { token, expiresAt };
}

export function clearAuthSession(): void {
  clearSession();
}

export function hasStoredAuthToken(): boolean {
  return localStorage.getItem(TOKEN_KEY) !== null;
}

export function emitAuthExpired(): void {
  window.dispatchEvent(new Event(AUTH_EXPIRED_EVENT));
}

function getLoginAttempts(now: number): number[] {
  const serialized = localStorage.getItem(LOGIN_ATTEMPTS_KEY);
  if (!serialized) return [];
  try {
    const attempts: unknown = JSON.parse(serialized);
    if (!Array.isArray(attempts) || !attempts.every((item) => typeof item === 'number')) {
      localStorage.removeItem(LOGIN_ATTEMPTS_KEY);
      return [];
    }
    return attempts.filter((timestamp) => now - timestamp < LOGIN_WINDOW_MS);
  } catch {
    localStorage.removeItem(LOGIN_ATTEMPTS_KEY);
    return [];
  }
}

export function getLoginRateLimit(now = Date.now()): {
  allowed: boolean;
  retryAfterSeconds: number;
} {
  const attempts = getLoginAttempts(now);
  if (attempts.length < MAX_LOGIN_ATTEMPTS) return { allowed: true, retryAfterSeconds: 0 };
  const oldestAttempt = Math.min(...attempts);
  return {
    allowed: false,
    retryAfterSeconds: Math.max(1, Math.ceil((oldestAttempt + LOGIN_WINDOW_MS - now) / 1000)),
  };
}

export function recordLoginAttempt(now = Date.now()): void {
  const attempts = getLoginAttempts(now);
  attempts.push(now);
  localStorage.setItem(LOGIN_ATTEMPTS_KEY, JSON.stringify(attempts));
}
