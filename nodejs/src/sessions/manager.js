'use strict';

const crypto = require('crypto');
const { SUITE_CLASSIC_01, makePairKey, encodeSuites } = require('../crypto/classicProtocol');

class SessionManager {
  constructor(options = {}) {
    this.defaultLifetimeSeconds = options.defaultLifetimeSeconds || 300;
    this.maxLifetimeSeconds = options.maxLifetimeSeconds || 3600;
    this.cleanupIntervalSeconds = options.cleanupIntervalSeconds || 60;
    this.logger = options.logger || null;
    // Explicit C-06 resource bounds (never arbitrarily evict live sessions or tombstones)
    this.maxSessions = options.maxSessions || 1000;
    this.maxTombstones = options.maxTombstones || 5000;
    this.maxChallenges = options.maxChallenges || 1000;
    this.maxChallengesPerDevice = options.maxChallengesPerDevice || 4;
    this.maxWsTokens = options.maxWsTokens || 2000;
    this.maxUsedWsTokens = options.maxUsedWsTokens || 5000;
    this.maxRestTokens = options.maxRestTokens || 2000;

    this.sessions = new Map();
    this.challenges = new Map(); // deviceId -> Map<challengeId, { challengeId, nonce, expiresAt }>
    this.authenticatedDevices = new Map(); // deviceId -> { authenticatedAt, method }
    this.wsTokens = new Map(); // tokenHex -> { deviceId, expiresAt } (in-memory only, single-use)
    this.usedWsTokens = new Map(); // tokenHex -> expiresAt (detects replay until expiry)
    this.restTokens = new Map(); // tokenHex -> { deviceId, expiresAt } (in-memory REST session-request auth)
    this.tombstones = new Map(); // sessionId -> expiresAt (terminated sessions cannot be revived)
    this._cleanupTimer = null;
  }

  /**
   * Tombstone a terminated or superseded sessionId until its original expiry window.
   * Any subsequent handshake, rotation, sync, or message referencing it must be rejected.
   *
   * C2-R1 Invariant:
   * Every admitted active session reserves 1 tombstone slot (`sessions.size + liveTombstones <= maxTombstones`).
   * Pass `fromActiveSession = true` when transitioning an already-admitted session into a tombstone
   * so termination is guaranteed to succeed using that session's reserved slot.
   */
  tombstoneSession(sessionId, ttlMs = this.maxLifetimeSeconds * 1000, { fromActiveSession = false } = {}) {
    if (!sessionId) return;
    if (!this.tombstones.has(sessionId) && !fromActiveSession) {
      if (this.tombstones.size + this.sessions.size >= this.maxTombstones) {
        this.cleanupExpired();
      }
      if (this.tombstones.size + this.sessions.size >= this.maxTombstones) {
        if (this.logger) {
          this.logger.error('Tombstone capacity (with active reservations) reached', {
            sessions: this.sessions.size,
            tombstones: this.tombstones.size,
            maxTombstones: this.maxTombstones,
          });
        }
        const err = new Error('Tombstone capacity exceeded');
        err.code = 'TOMBSTONE_CAPACITY_EXCEEDED';
        throw err;
      }
    }
    const expiresAt = Date.now() + Math.max(1000, ttlMs);
    const prev = this.tombstones.get(sessionId);
    if (prev === undefined || expiresAt > prev) {
      this.tombstones.set(sessionId, expiresAt);
    }
  }

  isTombstoned(sessionId, now = Date.now()) {
    const expiresAt = this.tombstones.get(sessionId);
    if (expiresAt === undefined) return false;
    if (now >= expiresAt) {
      this.tombstones.delete(sessionId);
      return false;
    }
    return true;
  }

  createSession({
    sessionId = `KRS-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    sourceDevice,
    targetDevice,
    sourceIP = null,
    targetIP = null,
    sourcePublicKey = null,
    targetPublicKey = null,
    suite = SUITE_CLASSIC_01,
    offeredSuites = [SUITE_CLASSIC_01],
    status = 'active',
    handshakeState = 'ACTIVE',
    lifetimeSeconds = this.defaultLifetimeSeconds,
  } = {}) {
    if (this.isTombstoned(sessionId)) {
      const err = new Error(`Session '${sessionId}' is permanently terminated`);
      err.code = 'SESSION_PERMANENTLY_TERMINATED';
      throw err;
    }
    if (
      !this.sessions.has(sessionId) &&
      (this.sessions.size >= this.maxSessions || this.sessions.size + this.tombstones.size >= this.maxTombstones)
    ) {
      this.cleanupExpired();
    }
    if (!this.sessions.has(sessionId) && this.sessions.size >= this.maxSessions) {
      const err = new Error('Session capacity exceeded');
      err.code = 'SESSION_CAPACITY_EXCEEDED';
      throw err;
    }
    if (!this.sessions.has(sessionId) && this.sessions.size + this.tombstones.size >= this.maxTombstones) {
      const err = new Error('Tombstone reservation capacity exceeded');
      err.code = 'TOMBSTONE_CAPACITY_EXCEEDED';
      throw err;
    }
    const now = Date.now();
    const clampedLifetime = Math.min(Math.max(1, lifetimeSeconds), this.maxLifetimeSeconds);
    const pairKey = sourceDevice && targetDevice && sourceDevice !== targetDevice
      ? makePairKey(sourceDevice, targetDevice)
      : null;

    // Metadata ONLY — Gateway MUST NOT generate, store, or hold endpoint traffic keys.
    const session = {
      sessionId,
      pairKey,
      sourceDevice,
      targetDevice,
      sourceIP,
      targetIP,
      sourcePublicKey,
      targetPublicKey,
      suite,
      offeredSuites: Array.isArray(offeredSuites) ? [...offeredSuites] : [SUITE_CLASSIC_01],
      keyEpoch: 1,
      committedEpoch: 1,
      handshakeState,
      pendingRotation: null,
      lastAbortedRotationId: null,
      rotationCount: 0,
      createdAt: now,
      lastActivity: now,
      expiresAt: now + clampedLifetime * 1000,
      lifetimeSeconds: clampedLifetime,
      status,
    };

    this.sessions.set(sessionId, session);
    return session;
  }

  /**
   * Atomic crossed-handshake arbitration (V1: one active session per device pair).
   * - If an ACTIVE session already exists for pairKey -> reject (never silently replace).
   * - If a pending HANDSHAKING session exists for pairKey -> lexicographically smaller
   *   initiator_id (ASCII byte order) wins; loser is aborted and tombstoned.
   */
  createSessionWithArbitration({
    sourceDevice,
    targetDevice,
    sourceIP = null,
    targetIP = null,
    sourcePublicKey = null,
    targetPublicKey = null,
    offeredSuites = [SUITE_CLASSIC_01],
    lifetimeSeconds = this.defaultLifetimeSeconds,
  } = {}) {
    // Validate canonical suite list encoding (rejects unsorted, duplicate, empty)
    encodeSuites(offeredSuites);
    if (!offeredSuites.includes(SUITE_CLASSIC_01)) {
      return { ok: false, reason: 'unsupported_suite' };
    }
    if (!sourceDevice || !targetDevice || sourceDevice === targetDevice) {
      return { ok: false, reason: 'invalid_participants' };
    }

    const pairKey = makePairKey(sourceDevice, targetDevice);
    let superseded = null;

    for (const existing of this.sessions.values()) {
      if (Date.now() >= existing.expiresAt) continue;
      if (existing.pairKey !== pairKey) continue;

      if (existing.status === 'active' || existing.status === 'ROTATING' || existing.handshakeState === 'ACTIVE') {
        return {
          ok: false,
          reason: 'session_already_active',
          existingSessionId: existing.sessionId,
        };
      }

      // Both handshaking: lexicographically smaller initiator_id (ASCII byte order) wins
      if (existing.handshakeState === 'HANDSHAKING') {
        if (sourceDevice < existing.sourceDevice) {
          // Incoming wins; abort and tombstone existing pending session
          this._cancelPendingRotation(existing, 'handshake_superseded_by_peer');
          this.tombstoneSession(existing.sessionId, Math.max(1000, existing.expiresAt - Date.now()), { fromActiveSession: true });
          this.sessions.delete(existing.sessionId);
          superseded = {
            sessionId: existing.sessionId,
            sourceDevice: existing.sourceDevice,
            targetDevice: existing.targetDevice,
          };
          break;
        }
        // Existing wins (or same initiator retry); tombstone the losing incoming attempt
        const losingSessionId = `KRS-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
        this.tombstoneSession(losingSessionId, this.defaultLifetimeSeconds * 1000);
        return {
          ok: false,
          reason: 'handshake_superseded_by_peer',
          winningSessionId: existing.sessionId,
          losingSessionId,
        };
      }
    }

    const session = this.createSession({
      sourceDevice,
      targetDevice,
      sourceIP,
      targetIP,
      sourcePublicKey,
      targetPublicKey,
      suite: SUITE_CLASSIC_01,
      offeredSuites,
      status: 'handshaking',
      handshakeState: 'HANDSHAKING',
      lifetimeSeconds,
    });

    return { ok: true, session, superseded };
  }

  _getTotalChallengeCount() {
    let total = 0;
    for (const devMap of this.challenges.values()) {
      total += devMap instanceof Map ? devMap.size : 1;
    }
    return total;
  }

  /**
   * Issue a single-use random challenge for Ed25519 authentication.
   * Challenge nonce material MUST come from the fail-closed EntropyClient (32 random bytes).
   * C2-R2 §3.2: Bounded multi-pending challenge map per device prevents unconditional overwrite DoS.
   */
  issueChallenge(deviceId, nonceBytes, ttlSeconds = 60) {
    if (!deviceId || typeof deviceId !== 'string') {
      throw new Error('deviceId is required to issue challenge');
    }
    if (!Buffer.isBuffer(nonceBytes) || nonceBytes.length !== 32) {
      throw new Error('Challenge nonce must be exactly 32 random bytes');
    }
    let devMap = this.challenges.get(deviceId);
    if (devMap && !(devMap instanceof Map)) {
      const legacy = devMap;
      devMap = new Map([[legacy.challengeId, legacy]]);
      this.challenges.set(deviceId, devMap);
    }
    if (!devMap) {
      devMap = new Map();
    }
    // Prune expired challenges for this device first
    const now = Date.now();
    for (const [cid, entry] of devMap.entries()) {
      if (now >= entry.expiresAt) devMap.delete(cid);
    }
    if (devMap.size >= this.maxChallengesPerDevice) {
      const err = new Error('Too many pending challenges for device');
      err.code = 'DEVICE_CHALLENGE_CAPACITY_EXCEEDED';
      throw err;
    }
    if (this._getTotalChallengeCount() >= this.maxChallenges) {
      this.cleanupExpired(now);
    }
    if (this._getTotalChallengeCount() >= this.maxChallenges) {
      const err = new Error('Challenge capacity exceeded');
      err.code = 'CHALLENGE_CAPACITY_EXCEEDED';
      throw err;
    }
    const challengeId = `CH-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const nonce = nonceBytes.toString('hex');
    const expiresAt = now + ttlSeconds * 1000;
    devMap.set(challengeId, { challengeId, nonce, expiresAt });
    this.challenges.set(deviceId, devMap);
    return { deviceId, challengeId, nonce, expiresAt: new Date(expiresAt).toISOString() };
  }

  verifyChallenge(deviceId, nonce) {
    const devMap = this.challenges.get(deviceId);
    if (!devMap) {
      return false;
    }
    const entries = devMap instanceof Map ? Array.from(devMap.entries()) : [[devMap.challengeId, devMap]];
    const now = Date.now();
    for (const [cid, entry] of entries) {
      if (now > entry.expiresAt) {
        if (devMap instanceof Map) devMap.delete(cid);
        else this.challenges.delete(deviceId);
        continue;
      }
      if (entry.nonce === nonce) {
        if (devMap instanceof Map) {
          devMap.delete(cid);
          if (devMap.size === 0) this.challenges.delete(deviceId);
        } else {
          this.challenges.delete(deviceId);
        }
        this.authenticatedDevices.set(deviceId, {
          authenticatedAt: new Date().toISOString(),
          method: 'nonce',
        });
        return true;
      }
    }
    return false;
  }

  /**
   * Verify a cryptographic Ed25519 signature over an issued single-use challenge nonce.
   * C2-R2 §3.2: Supports multi-pending challenges; consumes only the verified/targeted challengeId.
   */
  verifyChallengeSignature(deviceId, signatureBase64, publicKeyPem, challengeId = null) {
    const devMap = this.challenges.get(deviceId);
    if (!devMap) {
      return { ok: false, reason: 'no_active_challenge' };
    }
    if (!signatureBase64 || !publicKeyPem) {
      return { ok: false, reason: 'missing_signature_or_key' };
    }

    const isMap = devMap instanceof Map;
    const now = Date.now();
    const deleteEntry = (cid) => {
      if (isMap) {
        devMap.delete(cid);
        if (devMap.size === 0) this.challenges.delete(deviceId);
      } else {
        this.challenges.delete(deviceId);
      }
    };

    // Exact challengeId targeted: consume only that challenge on any verification attempt
    if (challengeId) {
      const entry = isMap ? devMap.get(challengeId) : (devMap.challengeId === challengeId ? devMap : null);
      if (!entry) {
        return { ok: false, reason: 'no_active_challenge' };
      }
      if (now > entry.expiresAt) {
        deleteEntry(entry.challengeId);
        return { ok: false, reason: 'challenge_expired' };
      }
      try {
        const sigBuf = Buffer.from(signatureBase64, 'base64');
        const dataBuf = Buffer.from(entry.nonce, 'utf8');
        const valid = crypto.verify(null, dataBuf, publicKeyPem, sigBuf);
        deleteEntry(entry.challengeId);
        if (!valid) {
          return { ok: false, reason: 'invalid_signature' };
        }
        this.authenticatedDevices.set(deviceId, {
          authenticatedAt: new Date().toISOString(),
          method: 'ed25519',
        });
        return { ok: true, challengeId: entry.challengeId };
      } catch (_err) {
        deleteEntry(entry.challengeId);
        return { ok: false, reason: 'verification_error' };
      }
    }

    // Legacy path (no challengeId provided): prune expired challenges first,
    // allow ONLY when exactly one live pending challenge exists; reject with
    // explicit `ambiguous_challenge` if multiple live pending challenges exist.
    const candidates = isMap ? Array.from(devMap.values()) : [devMap];
    const live = [];
    let hadExpired = false;
    for (const entry of candidates) {
      if (now > entry.expiresAt) {
        deleteEntry(entry.challengeId);
        hadExpired = true;
      } else {
        live.push(entry);
      }
    }
    if (live.length === 0) {
      return { ok: false, reason: hadExpired ? 'challenge_expired' : 'no_active_challenge' };
    }
    if (live.length > 1) {
      return { ok: false, reason: 'ambiguous_challenge' };
    }
    const only = live[0];
    try {
      const sigBuf = Buffer.from(signatureBase64, 'base64');
      const dataBuf = Buffer.from(only.nonce, 'utf8');
      const valid = crypto.verify(null, dataBuf, publicKeyPem, sigBuf);
      deleteEntry(only.challengeId);
      if (!valid) {
        return { ok: false, reason: 'invalid_signature' };
      }
      this.authenticatedDevices.set(deviceId, {
        authenticatedAt: new Date().toISOString(),
        method: 'ed25519',
      });
      return { ok: true, challengeId: only.challengeId };
    } catch (_err) {
      deleteEntry(only.challengeId);
      return { ok: false, reason: 'verification_error' };
    }
  }

  isAuthenticated(deviceId) {
    return this.authenticatedDevices.has(deviceId);
  }

  /**
   * Issue a single-use, device-bound, in-memory WebSocket upgrade token (C5).
   * Token material MUST come from the fail-closed EntropyClient (32 random bytes).
   */
  issueWsToken(deviceId, tokenBytes, ttlSeconds = 30) {
    if (!deviceId || typeof deviceId !== 'string') {
      throw new Error('deviceId is required to issue WS token');
    }
    if (!Buffer.isBuffer(tokenBytes) || tokenBytes.length !== 32) {
      throw new Error('WS token must be exactly 32 random bytes');
    }
    if (this.wsTokens.size >= this.maxWsTokens) {
      this.cleanupExpired();
    }
    if (this.wsTokens.size >= this.maxWsTokens) {
      const err = new Error('WebSocket token capacity exceeded');
      err.code = 'WS_TOKEN_CAPACITY_EXCEEDED';
      throw err;
    }
    const token = tokenBytes.toString('hex'); // exactly 64 hex chars
    const expiresAt = Date.now() + ttlSeconds * 1000;
    this.wsTokens.set(token, { deviceId, expiresAt });
    return { token, expiresAt: new Date(expiresAt).toISOString(), ttlSeconds };
  }

  /**
   * Validate and atomically consume a single-use WS upgrade token (C5).
   */
  consumeWsToken(tokenHex, now = Date.now()) {
    if (typeof tokenHex !== 'string' || !/^[0-9a-f]{64}$/i.test(tokenHex)) {
      return { ok: false, reason: 'malformed_token' };
    }
    const token = tokenHex.toLowerCase();
    const usedExpiry = this.usedWsTokens.get(token);
    if (usedExpiry !== undefined) {
      if (now > usedExpiry) {
        this.usedWsTokens.delete(token);
        return { ok: false, reason: 'token_expired' };
      }
      return { ok: false, reason: 'token_reused' };
    }

    const entry = this.wsTokens.get(token);
    if (!entry) {
      return { ok: false, reason: 'invalid_token' };
    }
    if (now > entry.expiresAt) {
      this.wsTokens.delete(token);
      return { ok: false, reason: 'token_expired' };
    }

    // Consume immediately (single-use)
    this.wsTokens.delete(token);
    if (this.usedWsTokens.size >= this.maxUsedWsTokens) {
      this.cleanupExpired(now);
    }
    if (this.usedWsTokens.size < this.maxUsedWsTokens) {
      this.usedWsTokens.set(token, entry.expiresAt);
    }
    return { ok: true, deviceId: entry.deviceId };
  }

  /**
   * Issue a device-bound in-memory REST authentication token for POST /api/session/request (C-02).
   * Token material MUST come from the fail-closed EntropyClient (32 random bytes).
   */
  issueRestToken(deviceId, tokenBytes, ttlSeconds = this.defaultLifetimeSeconds) {
    if (!deviceId || typeof deviceId !== 'string') {
      throw new Error('deviceId is required to issue REST token');
    }
    if (!Buffer.isBuffer(tokenBytes) || tokenBytes.length !== 32) {
      throw new Error('REST token must be exactly 32 random bytes');
    }
    if (this.restTokens.size >= this.maxRestTokens) {
      this.cleanupExpired();
    }
    if (this.restTokens.size >= this.maxRestTokens) {
      const err = new Error('REST token capacity exceeded');
      err.code = 'REST_TOKEN_CAPACITY_EXCEEDED';
      throw err;
    }
    const token = tokenBytes.toString('hex');
    const expiresAt = Date.now() + ttlSeconds * 1000;
    this.restTokens.set(token, { deviceId, expiresAt });
    return { token, expiresAt: new Date(expiresAt).toISOString(), ttlSeconds };
  }

  validateRestToken(tokenHex, now = Date.now()) {
    if (typeof tokenHex !== 'string' || !/^[0-9a-f]{64}$/i.test(tokenHex)) {
      return { ok: false, reason: 'malformed_token' };
    }
    const token = tokenHex.toLowerCase();
    const entry = this.restTokens.get(token);
    if (!entry) {
      return { ok: false, reason: 'invalid_token' };
    }
    if (now > entry.expiresAt) {
      this.restTokens.delete(token);
      return { ok: false, reason: 'token_expired' };
    }
    return { ok: true, deviceId: entry.deviceId };
  }

  revokeRestTokensForDevice(deviceId) {
    if (!deviceId) return 0;
    let removed = 0;
    for (const [token, entry] of this.restTokens.entries()) {
      if (entry.deviceId === deviceId) {
        this.restTokens.delete(token);
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Immediately invalidate all outstanding (unconsumed) WS upgrade tokens
   * bound to a specific device (e.g., on administrative revocation).
   */
  revokeWsTokensForDevice(deviceId) {
    if (!deviceId) return 0;
    let removed = 0;
    for (const [token, entry] of this.wsTokens.entries()) {
      if (entry.deviceId === deviceId) {
        this.wsTokens.delete(token);
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Clear all outstanding and used WS upgrade tokens & REST auth tokens (e.g., on device nuke).
   */
  clearAllWsTokens() {
    const count = this.wsTokens.size;
    this.wsTokens.clear();
    this.usedWsTokens.clear();
    this.restTokens.clear();
    return count;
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
      // Uses the session's reserved tombstone slot (C2-R1 invariant)
      this.tombstoneSession(sessionId, Math.max(1000, session.expiresAt - Date.now()), { fromActiveSession: true });
    }
    return this.sessions.delete(sessionId);
  }

  terminateSessionsByIP(ip) {
    let removed = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (session.sourceIP === ip || session.targetIP === ip) {
        this._cancelPendingRotation(session, 'session_terminated_ip_block');
        this.tombstoneSession(id, Math.max(1000, session.expiresAt - Date.now()), { fromActiveSession: true });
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
        this.tombstoneSession(id, Math.max(1000, session.expiresAt - Date.now()), { fromActiveSession: true });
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
      if (challenge instanceof Map) {
        for (const [cid, entry] of challenge.entries()) {
          if (now >= entry.expiresAt) {
            challenge.delete(cid);
          }
        }
        if (challenge.size === 0) {
          this.challenges.delete(deviceId);
        }
      } else if (now >= challenge.expiresAt) {
        this.challenges.delete(deviceId);
      }
    }
    for (const [token, entry] of this.wsTokens.entries()) {
      if (now >= entry.expiresAt) {
        this.wsTokens.delete(token);
      }
    }
    for (const [token, expiresAt] of this.usedWsTokens.entries()) {
      if (now >= expiresAt) {
        this.usedWsTokens.delete(token);
      }
    }
    for (const [token, entry] of this.restTokens.entries()) {
      if (now >= entry.expiresAt) {
        this.restTokens.delete(token);
      }
    }
    for (const [sessionId, expiresAt] of this.tombstones.entries()) {
      if (now >= expiresAt) {
        this.tombstones.delete(sessionId);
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
      suite: s.suite,
      rotationCount: s.rotationCount,
      keyEpoch: s.keyEpoch,
      committedEpoch: s.committedEpoch,
      handshakeState: s.handshakeState,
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
