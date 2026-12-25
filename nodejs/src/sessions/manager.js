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
    this._cleanupTimer = null;
  }

  createSession({
    sessionId = crypto.randomUUID(),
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
    const nonce = crypto.randomBytes(16).toString('hex');
    const expiresAt = Date.now() + ttlSeconds * 1000;
    this.challenges.set(deviceId, { nonce, expiresAt });
    return { deviceId, nonce, expiresAt: new Date(expiresAt).toISOString() };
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
    }
    return ok;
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

  terminateSession(sessionId) {
    return this.sessions.delete(sessionId);
  }

  terminateSessionsByIP(ip) {
    let removed = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (session.sourceIP === ip || session.targetIP === ip) {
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
      createdAt: new Date(s.createdAt).toISOString(),
      lastActivity: new Date(s.lastActivity).toISOString(),
      expiresAt: new Date(s.expiresAt).toISOString(),
      lifetimeSeconds: s.lifetimeSeconds,
      status: s.status,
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
