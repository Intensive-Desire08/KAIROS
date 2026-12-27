'use strict';

const crypto = require('crypto');

class SessionManager {
  constructor(options = {}) {
    this.defaultLifetimeSeconds = options.defaultLifetimeSeconds || 300;
    this.maxLifetimeSeconds = options.maxLifetimeSeconds || 3600;
    this.cleanupIntervalSeconds = options.cleanupIntervalSeconds || 60;
    this.logger = options.logger || null;
    this.sessions = new Map();
    this.challenges = new Map();
    this.authenticatedDevices = new Map(); // deviceId -> { authenticatedAt, method }
    this._cleanupTimer = null;
  }

  createSession({
    sessionId = `KRS-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    sourceDevice,
    targetDevice,
    sourceIP = null,
    targetIP = null,
    sourcePublicKey = null,
    targetPublicKey = null,
    sessionKey = null,
    lifetimeSeconds = this.defaultLifetimeSeconds,
  } = {}) {
    const now = Date.now();
    const clampedLifetime = Math.min(Math.max(1, lifetimeSeconds), this.maxLifetimeSeconds);
    const session = {
      sessionId,
      sourceDevice,
      targetDevice,
      sourceIP,
      targetIP,
      sourcePublicKey,
      targetPublicKey,
      sessionKey,
      previousKey: null,
      keyEpoch: 1,
      pendingRotation: null,
      lastAbortedRotationId: null,
      rotationCount: 0,
      createdAt: now,
      lastActivity: now,
      expiresAt: now + clampedLifetime * 1000,
      lifetimeSeconds: clampedLifetime,
      status: 'active',
    };

    this.sessions.set(sessionId, session);
    return session;
  }

  issueChallenge(deviceId, ttlSeconds = 60) {
    const challengeId = `CH-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const nonce = crypto.randomBytes(32).toString('hex');
    const expiresAt = Date.now() + ttlSeconds * 1000;
    this.challenges.set(deviceId, { challengeId, nonce, expiresAt });
    return { deviceId, challengeId, nonce, expiresAt: new Date(expiresAt).toISOString() };
  }

  verifyChallenge(deviceId, nonce) {
    const entry = this.challenges.get(deviceId);
    if (!entry) {
      return false;
    }
    if (Date.now() > entry.expiresAt) {
      this.challenges.delete(deviceId);
      return false;
    }
    const ok = entry.nonce === nonce;
    if (ok) {
      this.challenges.delete(deviceId);
      this.authenticatedDevices.set(deviceId, {
        authenticatedAt: new Date().toISOString(),
        method: 'nonce',
      });
    }
    return ok;
  }

  /**
   * Verify a cryptographic Ed25519 signature over the issued single-use challenge nonce.
   */
  verifyChallengeSignature(deviceId, signatureBase64, publicKeyPem) {
    const entry = this.challenges.get(deviceId);
    if (!entry) {
      return { ok: false, reason: 'no_active_challenge' };
    }
    if (Date.now() > entry.expiresAt) {
      this.challenges.delete(deviceId);
      return { ok: false, reason: 'challenge_expired' };
    }
    if (!signatureBase64 || !publicKeyPem) {
      return { ok: false, reason: 'missing_signature_or_key' };
    }

    try {
      const sigBuf = Buffer.from(signatureBase64, 'base64');
      const dataBuf = Buffer.from(entry.nonce, 'utf8');
      const valid = crypto.verify(null, dataBuf, publicKeyPem, sigBuf);
      // Single-use: consume challenge on any verification attempt to prevent replay
      this.challenges.delete(deviceId);
      if (!valid) {
        return { ok: false, reason: 'invalid_signature' };
      }
      this.authenticatedDevices.set(deviceId, {
        authenticatedAt: new Date().toISOString(),
        method: 'ed25519',
      });
      return { ok: true, challengeId: entry.challengeId };
    } catch (_err) {
      this.challenges.delete(deviceId);
      return { ok: false, reason: 'verification_error' };
    }
  }

  isAuthenticated(deviceId) {
    return this.authenticatedDevices.has(deviceId);
  }

  getSession(sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return null;
    }
    if (Date.now() >= session.expiresAt) {
      this.sessions.delete(sessionId);
      return null;
    }
    return session;
  }

  updateKey(sessionId, newKey) {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return false;
    }
    session.sessionKey = newKey;
    session.lastActivity = Date.now();
    return true;
  }

  updateExpiry(sessionId, newExpiryTimestamp) {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return false;
    }
    const ms = newExpiryTimestamp instanceof Date ? newExpiryTimestamp.getTime() : Number(newExpiryTimestamp);
    session.expiresAt = ms;
    session.lifetimeSeconds = Math.max(0, Math.round((ms - Date.now()) / 1000));
    return true;
  }

  incrementRotationCount(sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return false;
    }
    session.rotationCount += 1;
    session.lastActivity = Date.now();
    return true;
  }

  isRotating(sessionId) {
    const session = this.getSession(sessionId);
    return Boolean(session && session.status === 'ROTATING');
  }

  setStatus(sessionId, status) {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return false;
    }
    session.status = status;
    session.lastActivity = Date.now();
    return true;
  }

  _cancelPendingRotation(session, reason = 'session_terminated') {
    if (session && session.pendingRotation && typeof session.pendingRotation.cancel === 'function') {
      const cancel = session.pendingRotation.cancel;
      session.pendingRotation.cancel = null;
      cancel(reason);
    }
    if (session) {
      session.pendingRotation = null;
    }
  }

  terminateSession(sessionId) {
    const session = this.sessions.get(sessionId);
    if (session) {
      this._cancelPendingRotation(session, 'session_terminated');
    }
    return this.sessions.delete(sessionId);
  }

  terminateSessionsByIP(ip) {
    let removed = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (session.sourceIP === ip || session.targetIP === ip) {
        this._cancelPendingRotation(session, 'session_terminated_ip_block');
        this.sessions.delete(id);
        removed += 1;
      }
    }
    return removed;
  }

  terminateAllSessionsForDevice(deviceId) {
    let removed = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (session.sourceDevice === deviceId || session.targetDevice === deviceId) {
        this._cancelPendingRotation(session, 'session_terminated_device_revoked');
        this.sessions.delete(id);
        removed += 1;
      }
    }
    return removed;
  }

  cleanupExpired(now = Date.now()) {
    let removed = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (now >= session.expiresAt) {
        this._cancelPendingRotation(session, 'session_expired');
        this.sessions.delete(id);
        removed += 1;
      }
    }
    for (const [deviceId, challenge] of this.challenges.entries()) {
      if (now >= challenge.expiresAt) {
        this.challenges.delete(deviceId);
      }
    }
    if (removed > 0 && this.logger) {
      this.logger.debug('Expired sessions cleaned up', { removed });
    }
    return removed;
  }

  startCleanupTimer() {
    if (this._cleanupTimer) {
      return;
    }
    this._cleanupTimer = setInterval(() => {
      this.cleanupExpired();
    }, this.cleanupIntervalSeconds * 1000);
    if (typeof this._cleanupTimer.unref === 'function') {
      this._cleanupTimer.unref();
    }
  }

  stopCleanupTimer() {
    if (this._cleanupTimer) {
      clearInterval(this._cleanupTimer);
      this._cleanupTimer = null;
    }
  }

  listSessions() {
    this.cleanupExpired();
    return Array.from(this.sessions.values()).map((s) => ({
      sessionId: s.sessionId,
      sourceDevice: s.sourceDevice,
      targetDevice: s.targetDevice,
      sourceIP: s.sourceIP,
      targetIP: s.targetIP,
      rotationCount: s.rotationCount,
      keyEpoch: s.keyEpoch,
      createdAt: new Date(s.createdAt).toISOString(),
      lastActivity: new Date(s.lastActivity).toISOString(),
      expiresAt: new Date(s.expiresAt).toISOString(),
      lifetimeSeconds: s.lifetimeSeconds,
      status: s.status,
      rotating: s.status === 'ROTATING',
    }));
  }

  getActiveCount() {
    this.cleanupExpired();
    return this.sessions.size;
  }
}

module.exports = {
  SessionManager,
};
