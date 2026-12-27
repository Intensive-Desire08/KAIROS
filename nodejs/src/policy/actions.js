'use strict';

/**
 * Action execution functions for the Dynamic Threat Response Engine (DTRE).
 * See Technical Specification — Module 3, Section 6.5, 7.4.
 *
 * `ActionExecutor` is constructed with references to the Gateway's core
 * modules (Session Manager, Crypto Engine, Entropy Pool, WebSocket Server,
 * Device Registry, Logger) via dependency injection. Those modules live in
 * the Gateway (Module 2) and are NOT implemented here — this keeps the
 * DTRE testable in isolation (Section 12.2/12.3) and decoupled from the
 * Gateway's internals, integrating via the interfaces documented in
 * Section 7.4.
 *
 * Every dependency is expected to expose an async-friendly API; see the
 * `Deps` typedef-style comment below for the minimal contract each one
 * must satisfy. A `NullLogger`/no-op fallback is used for any dependency
 * that's omitted, so this module can also run in unit tests with zero
 * setup for actions that don't need it.
 *
 * Expected dependency shape (see Gateway spec, Module 2, for the real
 * implementations):
 *   sessionManager: {
 *     getSession(sessionId) -> { sourceDevice, targetDevice, sourceIP,
 *       targetIP, sourcePublicKey, targetPublicKey, rotationCount, ... }
 *     updateKey(sessionId, newKey)
 *     updateExpiry(sessionId, newExpiryTimestamp)
 *     incrementRotationCount(sessionId)
 *     terminateSession(sessionId)
 *     terminateSessionsByIP(ip)
 *     terminateAllSessionsForDevice(deviceId)
 *   }
 *   cryptoEngine: { rsaEncrypt(buffer, publicKeyPem) -> base64String }
 *   entropyPool: { getRandomBytes(n) -> Buffer }
 *   webSocketServer: {
 *     notifyDevice(deviceId, messageObject) -> Promise<boolean>
 *     sendError(deviceId, errorObject) -> Promise<boolean>
 *   }
 *   deviceRegistry: { getPublicKey(deviceId) -> string, clearRegistration(deviceId) }
 *   blocklist: Blocklist instance (see ./blocklist.js)
 *   rateLimiter: RateLimiter instance (see ./rateLimiter.js)
 *   logger: { info(msg), warn(msg), error(msg) }
 */

// Require the whole module rather than destructuring (see engine.js for
// why: it keeps thresholds.reload() and test spies working correctly).
const crypto = require('crypto');
const { performance } = require('perf_hooks');
const thresholds = require('./thresholds');
const { AuditLedger } = require('./auditLedger');

const HYBRID_SUITE = 'KAIROS-HYBRID-01';

const noopLogger = {
  info: () => {},
  warn: () => {},
  error: () => {},
};

const KEY_LIFETIME_SECONDS = {
  GREEN: 300,
  YELLOW: 300,
  ORANGE: 60,
  RED: 30,
};

function nowIso() {
  return new Date().toISOString();
}

function jsonLog(logger, level, event, fields) {
  const entry = { level, timestamp: nowIso(), event, ...fields };
  const line = JSON.stringify(entry);
  if (level === 'error' || level === 'critical') logger.error(line);
  else if (level === 'warn') logger.warn(line);
  else logger.info(line);
}

class ActionExecutor {
  constructor(deps = {}) {
    this.sessionManager = deps.sessionManager || null;
    this.cryptoEngine = deps.cryptoEngine || null;
    this.entropyPool = deps.entropyPool || null;
    this.webSocketServer = deps.webSocketServer || null;
    this.deviceRegistry = deps.deviceRegistry || null;
    this.blocklist = deps.blocklist || null;
    this.rateLimiter = deps.rateLimiter || null;
    this.logger = deps.logger || noopLogger;
    this.auditLedger = deps.auditLedger || new AuditLedger();
    this._seenNonces = new Set();
    this._rotationLatenciesMs = [];
    this._rotationLocks = new Set();
    this.rotationAckTimeoutMs = deps.rotationAckTimeoutMs !== undefined ? deps.rotationAckTimeoutMs : 3000;
    this.rotationMaxRetries = deps.rotationMaxRetries !== undefined ? deps.rotationMaxRetries : 2;
    this.rotationRetryDelayMs = deps.rotationRetryDelayMs !== undefined ? deps.rotationRetryDelayMs : 100;
  }

  verifyReplayNonce(nonce) {
    if (!nonce || this._seenNonces.has(nonce)) {
      return false;
    }
    this._seenNonces.add(nonce);
    return true;
  }

  getRotationMetrics() {
    const sorted = this._rotationLatenciesMs.slice().sort((a, b) => a - b);
    const n = sorted.length;
    if (n === 0) {
      return { count: 0, medianMs: 0, p95Ms: 0, p99Ms: 0 };
    }
    const pct = (p) => sorted[Math.min(n - 1, Math.floor(p * (n - 1)))];
    return {
      count: n,
      medianMs: pct(0.5),
      p95Ms: pct(0.95),
      p99Ms: pct(0.99),
    };
  }

  _requireSession(sessionId) {
    if (!this.sessionManager) {
      throw new Error('sessionManager dependency not configured');
    }
    const session = this.sessionManager.getSession(sessionId);
    if (!session) {
      throw new Error(`INVALID_SESSION: no session found for ${sessionId}`);
    }
    return session;
  }

  async _safeNotify(deviceId, message) {
    if (!this.webSocketServer || typeof this.webSocketServer.notifyDevice !== 'function') {
      return false;
    }
    try {
      return Boolean(await this.webSocketServer.notifyDevice(deviceId, message));
    } catch (_err) {
      return false;
    }
  }

  _roleForDevice(session, authenticatedDeviceId) {
    if (!session || !authenticatedDeviceId) return null;
    if (authenticatedDeviceId === session.sourceDevice) return 'source';
    if (authenticatedDeviceId === session.targetDevice) return 'target';
    return null;
  }

  _waitForAcks(pending, ackMapKey, timeoutMs) {
    const acks = pending[ackMapKey];
    if (acks.source && acks.target) {
      return Promise.resolve({ ok: true });
    }
    return new Promise((resolve) => {
      let settled = false;
      const finish = (outcome) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (pending._resolveWaiter === finish) pending._resolveWaiter = null;
        if (pending.cancel === onCancel) pending.cancel = null;
        resolve(outcome);
      };
      const onCancel = (reason) => finish({ ok: false, aborted: true, reason: reason || 'cancelled' });
      const timer = setTimeout(() => finish({ ok: false, timedOut: true }), timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
      pending._resolveWaiter = finish;
      pending.cancel = onCancel;
    });
  }

  /**
   * Handle authenticated `key_rotate_prepare_ack` from a session participant.
   * Always uses authenticated WebSocket identity (never untrusted body deviceId).
   */
  handlePrepareAck(authenticatedDeviceId, msg = {}) {
    const sessionId = msg.session_id || msg.sessionId;
    const session = this.sessionManager ? this.sessionManager.getSession(sessionId) : null;
    if (!session) {
      return { accepted: false, reason: 'invalid_session' };
    }
    const role = this._roleForDevice(session, authenticatedDeviceId);
    if (!role) {
      this.auditLedger.append('rotate_key_ack_rejected', sessionId, {
        phase: 'prepare',
        deviceId: authenticatedDeviceId,
        reason: 'unauthorized_participant',
      });
      return { accepted: false, reason: 'unauthorized_participant' };
    }
    const pending = session.pendingRotation;
    if (!pending || pending.phase !== 'AWAITING_PREPARE_ACKS') {
      return { accepted: false, reason: 'no_matching_prepare_phase' };
    }
    if (msg.rotation_id !== pending.rotationId || Number(msg.epoch) !== pending.targetEpoch) {
      return { accepted: false, reason: 'stale_or_mismatched_ack' };
    }
    if (Date.now() > pending.expiresAt) {
      return { accepted: false, reason: 'ack_expired' };
    }
    if (msg.status === 'error') {
      this.auditLedger.append('rotate_key_prepare_ack', sessionId, {
        rotationId: pending.rotationId,
        epoch: pending.targetEpoch,
        deviceId: authenticatedDeviceId,
        status: 'error',
      });
      if (pending._resolveWaiter) {
        pending._resolveWaiter({ ok: false, deviceError: true, deviceId: authenticatedDeviceId });
      }
      return { accepted: true, status: 'error' };
    }
    if (msg.status !== 'ok') {
      return { accepted: false, reason: 'invalid_ack_status' };
    }
    if (pending.prepareAcks[role]) {
      return { accepted: true, duplicate: true };
    }
    pending.prepareAcks[role] = true;
    this.auditLedger.append('rotate_key_prepare_ack', sessionId, {
      rotationId: pending.rotationId,
      epoch: pending.targetEpoch,
      deviceId: authenticatedDeviceId,
      status: 'ok',
    });
    if (pending.prepareAcks.source && pending.prepareAcks.target && pending._resolveWaiter) {
      pending._resolveWaiter({ ok: true });
    }
    return { accepted: true, status: 'ok' };
  }

  /**
   * Handle authenticated `key_rotate_commit_ack` from a session participant.
   */
  handleCommitAck(authenticatedDeviceId, msg = {}) {
    const sessionId = msg.session_id || msg.sessionId;
    const session = this.sessionManager ? this.sessionManager.getSession(sessionId) : null;
    if (!session) {
      return { accepted: false, reason: 'invalid_session' };
    }
    const role = this._roleForDevice(session, authenticatedDeviceId);
    if (!role) {
      this.auditLedger.append('rotate_key_ack_rejected', sessionId, {
        phase: 'commit',
        deviceId: authenticatedDeviceId,
        reason: 'unauthorized_participant',
      });
      return { accepted: false, reason: 'unauthorized_participant' };
    }
    const pending = session.pendingRotation;
    if (!pending || pending.phase !== 'AWAITING_COMMIT_ACKS') {
      return { accepted: false, reason: 'no_matching_commit_phase' };
    }
    if (msg.rotation_id !== pending.rotationId || Number(msg.epoch) !== pending.targetEpoch) {
      return { accepted: false, reason: 'stale_or_mismatched_ack' };
    }
    if (msg.status !== 'ok') {
      this.auditLedger.append('rotate_key_commit_ack', sessionId, {
        rotationId: pending.rotationId,
        epoch: pending.targetEpoch,
        deviceId: authenticatedDeviceId,
        status: 'error',
      });
      if (pending._resolveWaiter) {
        pending._resolveWaiter({ ok: false, deviceError: true, deviceId: authenticatedDeviceId });
      }
      return { accepted: true, status: 'error' };
    }
    if (pending.commitAcks[role]) {
      return { accepted: true, duplicate: true };
    }
    pending.commitAcks[role] = true;
    this.auditLedger.append('rotate_key_commit_ack', sessionId, {
      rotationId: pending.rotationId,
      epoch: pending.targetEpoch,
      deviceId: authenticatedDeviceId,
      status: 'ok',
    });
    if (pending.commitAcks.source && pending.commitAcks.target && pending._resolveWaiter) {
      pending._resolveWaiter({ ok: true });
    }
    return { accepted: true, status: 'ok' };
  }

  /**
   * Reconcile participant epoch on reconnect or explicit `session_sync`.
   */
  async handleSessionSync(sessionId, authenticatedDeviceId) {
    const session = this.sessionManager ? this.sessionManager.getSession(sessionId) : null;
    if (!session) {
      return { ok: false, reason: 'invalid_session' };
    }
    const role = this._roleForDevice(session, authenticatedDeviceId);
    if (!role) {
      return { ok: false, reason: 'unauthorized_participant' };
    }
    const pending = session.pendingRotation;
    const syncMsg = {
      type: 'session_sync',
      session_id: session.sessionId,
      committed_epoch: session.keyEpoch || 1,
      status: session.status,
      pending_rotation_id: pending ? pending.rotationId : null,
      pending_phase: pending ? pending.phase : null,
      pending_epoch: pending ? pending.targetEpoch : null,
      last_aborted_rotation_id: session.lastAbortedRotationId || null,
    };
    await this._safeNotify(authenticatedDeviceId, syncMsg);

    // Re-deliver pending phase envelope/commit for the reconnecting participant
    if (pending) {
      if (pending.phase === 'AWAITING_PREPARE_ACKS' && !pending.prepareAcks[role]) {
        await this._safeNotify(authenticatedDeviceId, {
          type: 'key_rotate_prepare',
          session_id: session.sessionId,
          rotation_id: pending.rotationId,
          epoch: pending.targetEpoch,
          encrypted_key: role === 'source' ? pending.sourceEnvelope : pending.targetEnvelope,
          reason: pending.reason,
          expires_at: new Date(pending.expiresAt).toISOString(),
        });
      } else if (pending.phase === 'AWAITING_COMMIT_ACKS' && !pending.commitAcks[role]) {
        await this._safeNotify(authenticatedDeviceId, {
          type: 'key_rotate_commit',
          session_id: session.sessionId,
          rotation_id: pending.rotationId,
          epoch: pending.targetEpoch,
        });
      }
    }
    return { ok: true, sync: syncMsg };
  }

  async reconcileDeviceOnReconnect(authenticatedDeviceId) {
    if (!this.sessionManager || !authenticatedDeviceId) return [];
    const results = [];
    for (const session of this.sessionManager.sessions.values()) {
      if (session.sourceDevice === authenticatedDeviceId || session.targetDevice === authenticatedDeviceId) {
        if (session.pendingRotation || session.lastAbortedRotationId) {
          results.push(await this.handleSessionSync(session.sessionId, authenticatedDeviceId));
        }
      }
    }
    return results;
  }

  /**
   * rotateSessionKey() — D10 Two-Phase Key Rotation with Traffic Barrier (ROTATING).
   * Prepare -> Prepare ACK (both) -> Commit Epoch -> Commit ACK (both) -> Resume Traffic.
   * Never logs raw session keys, pending keys, or plaintext key envelopes.
   * NOTE: D3 (hybridEncrypt confidentiality) remains unresolved; this is state-management only.
   */
  async rotateSessionKey(sessionId, options = {}) {
    if (this._rotationLocks.has(sessionId)) {
      jsonLog(this.logger, 'info', 'rotation_coalesced', {
        action: 'rotate_key',
        session_id: sessionId,
        reason: 'rotation_in_progress',
      });
      this.auditLedger.append('rotate_key_skipped', sessionId, { reason: 'rotation_in_progress' });
      return { success: false, skipped: true, reason: 'rotation_in_progress' };
    }
    this._rotationLocks.add(sessionId);
    try {
      return await this._executeRotateSessionKey(sessionId, options);
    } finally {
      this._rotationLocks.delete(sessionId);
    }
  }

  async _executeRotateSessionKey(sessionId, options = {}) {
    const t0 = performance.now();
    const ackTimeoutMs = options.ackTimeoutMs !== undefined ? options.ackTimeoutMs : this.rotationAckTimeoutMs;
    const maxRetries = options.maxRetries !== undefined ? options.maxRetries : this.rotationMaxRetries;
    const retryDelayMs = options.retryDelayMs !== undefined ? options.retryDelayMs : this.rotationRetryDelayMs;
    const reason = options.reason || 'threat_detected';

    let session;
    try {
      session = this._requireSession(sessionId);
    } catch (err) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'rotate_key',
        session_id: sessionId,
        error: err.message,
        error_code: 'INVALID_SESSION',
      });
      this.auditLedger.append('rotate_key_failed', sessionId, { error_code: 'INVALID_SESSION' });
      return { success: false, error: err.message, error_code: 'INVALID_SESSION' };
    }

    // Activate traffic barrier immediately before generating/staging new key
    session.status = 'ROTATING';
    const previousKey = session.sessionKey;
    const currentEpoch = session.keyEpoch || 1;
    const targetEpoch = currentEpoch + 1;
    const rotationId = `ROT-${crypto.randomBytes(6).toString('hex')}`;

    const restoreActiveIfPresent = () => {
      const s = this.sessionManager ? this.sessionManager.getSession(sessionId) : session;
      if (s && s.pendingRotation && s.pendingRotation.rotationId === rotationId) {
        s.pendingRotation = null;
      }
      if (s && s.status === 'ROTATING') {
        s.status = 'active';
      }
    };

    let newKey;
    try {
      newKey = this.entropyPool
        ? await this.entropyPool.getRandomBytes(32)
        : crypto.randomBytes(32);
    } catch (_err) {
      try {
        newKey = this.entropyPool
          ? await this.entropyPool.getRandomBytes(32)
          : crypto.randomBytes(32);
      } catch (_err2) {
        restoreActiveIfPresent();
        jsonLog(this.logger, 'error', 'action_failed', {
          action: 'rotate_key',
          session_id: sessionId,
          rotation_id: rotationId,
          error: 'Key generation failed',
          error_code: 'ENTROPY_UNAVAILABLE',
          retry_count: 1,
        });
        this.auditLedger.append('rotate_key_failed', sessionId, {
          rotationId,
          error_code: 'ENTROPY_UNAVAILABLE',
        });
        return { success: false, committed: false, rotationId, error: 'Key generation failed', error_code: 'ENTROPY_UNAVAILABLE' };
      }
    }

    const sourceNonce = crypto.randomBytes(12).toString('hex');
    const targetNonce = crypto.randomBytes(12).toString('hex');
    if (!this.verifyReplayNonce(sourceNonce) || !this.verifyReplayNonce(targetNonce)) {
      restoreActiveIfPresent();
      return { success: false, committed: false, rotationId, error: 'Nonce replay detected', error_code: 'NONCE_REPLAY' };
    }

    let encryptedSource;
    let encryptedTarget;
    try {
      encryptedSource = this.cryptoEngine
        ? await this.cryptoEngine.hybridEncrypt(newKey, session.sourcePublicKey, {
            suite: HYBRID_SUITE,
            nonce: sourceNonce,
          })
        : newKey.toString('base64');
      encryptedTarget = this.cryptoEngine
        ? await this.cryptoEngine.hybridEncrypt(newKey, session.targetPublicKey, {
            suite: HYBRID_SUITE,
            nonce: targetNonce,
          })
        : newKey.toString('base64');
    } catch (_err) {
      restoreActiveIfPresent();
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'rotate_key',
        session_id: sessionId,
        rotation_id: rotationId,
        error: 'Hybrid encryption failed',
        error_code: 'HYBRID_ENCRYPTION_FAILED',
      });
      this.auditLedger.append('rotate_key_failed', sessionId, {
        rotationId,
        error_code: 'HYBRID_ENCRYPTION_FAILED',
      });
      return { success: false, committed: false, rotationId, error: 'Hybrid encryption failed', error_code: 'HYBRID_ENCRYPTION_FAILED' };
    }

    // Re-check session existence & revocation before sending prepare (D8)
    const prePrepareSession = this.sessionManager ? this.sessionManager.getSession(sessionId) : session;
    if (!prePrepareSession) {
      this.auditLedger.append('rotate_key_failed', sessionId, {
        rotationId,
        error_code: 'SESSION_INVALID_BEFORE_COMMIT',
      });
      return {
        success: false,
        committed: false,
        rotationId,
        error: 'Session revoked or expired before rotation prepare',
        error_code: 'SESSION_INVALID_BEFORE_COMMIT',
      };
    }

    if (!this.webSocketServer) {
      restoreActiveIfPresent();
      this.auditLedger.append('rotate_key_failed', sessionId, {
        rotationId,
        error_code: 'WEBSOCKET_UNAVAILABLE',
      });
      return {
        success: false,
        committed: false,
        rotationId,
        error: 'WebSocket server unavailable for key rotation ACKs',
        error_code: 'WEBSOCKET_UNAVAILABLE',
      };
    }

    const totalPrepareWindowMs = ackTimeoutMs * (maxRetries + 1) + retryDelayMs * maxRetries + 1000;
    const pending = {
      rotationId,
      targetEpoch,
      phase: 'AWAITING_PREPARE_ACKS',
      newKey,
      sourceNonce,
      targetNonce,
      sourceEnvelope: encryptedSource,
      targetEnvelope: encryptedTarget,
      reason,
      prepareAcks: { source: false, target: false },
      commitAcks: { source: false, target: false },
      deliveredPrepare: { source: false, target: false },
      deliveredCommit: { source: false, target: false },
      startedAt: Date.now(),
      expiresAt: Date.now() + totalPrepareWindowMs,
      _resolveWaiter: null,
      cancel: null,
    };
    prePrepareSession.pendingRotation = pending;

    this.auditLedger.append('rotate_key_prepare', sessionId, {
      rotationId,
      targetEpoch,
      suite: HYBRID_SUITE,
      sourceNonce,
      targetNonce,
      sourceDevice: prePrepareSession.sourceDevice,
      targetDevice: prePrepareSession.targetDevice,
    });

    const sendPrepare = async (onlyMissing = false) => {
      const base = {
        type: 'key_rotate_prepare',
        session_id: sessionId,
        rotation_id: rotationId,
        epoch: targetEpoch,
        reason,
        expires_at: new Date(pending.expiresAt).toISOString(),
      };
      if (!onlyMissing || !pending.prepareAcks.source) {
        const ok = await this._safeNotify(prePrepareSession.sourceDevice, {
          ...base,
          encrypted_key: encryptedSource,
        });
        pending.deliveredPrepare.source = pending.deliveredPrepare.source || ok;
      }
      if (!onlyMissing || !pending.prepareAcks.target) {
        const ok = await this._safeNotify(prePrepareSession.targetDevice, {
          ...base,
          encrypted_key: encryptedTarget,
        });
        pending.deliveredPrepare.target = pending.deliveredPrepare.target || ok;
      }
    };

    // === PHASE 1: PREPARE ===
    let prepareResult = { ok: false };
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      if (attempt > 0) {
        this.auditLedger.append('rotate_key_retry', sessionId, {
          phase: 'prepare',
          rotationId,
          targetEpoch,
          attempt,
          missing: [
            !pending.prepareAcks.source ? prePrepareSession.sourceDevice : null,
            !pending.prepareAcks.target ? prePrepareSession.targetDevice : null,
          ].filter(Boolean),
        });
        if (retryDelayMs > 0) {
          await new Promise((r) => setTimeout(r, retryDelayMs));
        }
      }
      if (!this.sessionManager.getSession(sessionId)) {
        prepareResult = { ok: false, aborted: true, reason: 'session_terminated' };
        break;
      }
      // Register waiter BEFORE sending so synchronous mock ACKs are never missed
      const waiterPromise = this._waitForAcks(pending, 'prepareAcks', ackTimeoutMs);
      await sendPrepare(attempt > 0);
      prepareResult = await waiterPromise;
      if (prepareResult.ok || prepareResult.aborted || prepareResult.deviceError) {
        break;
      }
    }

    if (!prepareResult.ok) {
      const stillActive = this.sessionManager.getSession(sessionId);
      if (!stillActive || prepareResult.aborted) {
        this.auditLedger.append('rotate_key_failed', sessionId, {
          rotationId,
          targetEpoch,
          error_code: 'SESSION_INVALID_BEFORE_COMMIT',
          reason: prepareResult.reason || 'session_terminated',
        });
        return {
          success: false,
          committed: false,
          rotationId,
          error: 'Session revoked or expired during prepare phase',
          error_code: 'SESSION_INVALID_BEFORE_COMMIT',
        };
      }

      const deliveredTo = [
        pending.deliveredPrepare.source ? stillActive.sourceDevice : null,
        pending.deliveredPrepare.target ? stillActive.targetDevice : null,
      ].filter(Boolean);
      const ackedBy = [
        pending.prepareAcks.source ? stillActive.sourceDevice : null,
        pending.prepareAcks.target ? stillActive.targetDevice : null,
      ].filter(Boolean);
      const missing = [
        !pending.prepareAcks.source ? stillActive.sourceDevice : null,
        !pending.prepareAcks.target ? stillActive.targetDevice : null,
      ].filter(Boolean);

      // Keep old sessionKey intact; abort any participant that prepared
      const abortMsg = {
        type: 'key_rotate_abort',
        session_id: sessionId,
        rotation_id: rotationId,
        epoch: targetEpoch,
        reason: prepareResult.deviceError ? 'participant_error' : 'prepare_ack_timeout',
      };
      if (pending.prepareAcks.source || pending.deliveredPrepare.source) {
        await this._safeNotify(stillActive.sourceDevice, abortMsg);
      }
      if (pending.prepareAcks.target || pending.deliveredPrepare.target) {
        await this._safeNotify(stillActive.targetDevice, abortMsg);
      }
      stillActive.lastAbortedRotationId = rotationId;
      stillActive.pendingRotation = null;
      stillActive.status = 'active';

      const errorCode =
        deliveredTo.length === 0
          ? 'WEBSOCKET_SEND_FAILED'
          : ackedBy.length > 0
            ? 'PARTIAL_DELIVERY'
            : 'PREPARE_ACK_TIMEOUT';

      this.auditLedger.append(
        ackedBy.length > 0 ? 'rotate_key_aborted_partial' : 'rotate_key_aborted',
        sessionId,
        {
          rotationId,
          targetEpoch,
          error_code: errorCode,
          deliveredTo,
          ackedBy,
          missing,
        }
      );
      jsonLog(this.logger, 'warn', 'key_rotation_aborted', {
        session_id: sessionId,
        rotation_id: rotationId,
        error_code: errorCode,
        acked_by: ackedBy,
        missing,
      });

      return {
        success: false,
        committed: false,
        rotationId,
        keyEpoch: stillActive.keyEpoch,
        deliveredTo,
        ackedBy,
        missing,
        error: `Prepare phase failed (${errorCode})`,
        error_code: errorCode,
      };
    }

    // === PHASE 2: COMMIT (traffic barrier stays ROTATING) ===
    const commitSession = this.sessionManager.getSession(sessionId);
    if (!commitSession) {
      this.auditLedger.append('rotate_key_failed', sessionId, {
        rotationId,
        targetEpoch,
        error_code: 'SESSION_INVALID_BEFORE_COMMIT',
      });
      return {
        success: false,
        committed: false,
        rotationId,
        error: 'Session revoked or expired before commit',
        error_code: 'SESSION_INVALID_BEFORE_COMMIT',
      };
    }

    commitSession.previousKey = previousKey;
    commitSession.keyEpoch = targetEpoch;
    pending.phase = 'AWAITING_COMMIT_ACKS';
    pending.expiresAt = Date.now() + ackTimeoutMs * (maxRetries + 1) + retryDelayMs * maxRetries + 1000;
    if (this.sessionManager) {
      this.sessionManager.updateKey(sessionId, newKey);
      this.sessionManager.incrementRotationCount(sessionId);
    }

    const sendCommit = async (onlyMissing = false) => {
      const msg = {
        type: 'key_rotate_commit',
        session_id: sessionId,
        rotation_id: rotationId,
        epoch: targetEpoch,
      };
      if (!onlyMissing || !pending.commitAcks.source) {
        const ok = await this._safeNotify(commitSession.sourceDevice, msg);
        pending.deliveredCommit.source = pending.deliveredCommit.source || ok;
      }
      if (!onlyMissing || !pending.commitAcks.target) {
        const ok = await this._safeNotify(commitSession.targetDevice, msg);
        pending.deliveredCommit.target = pending.deliveredCommit.target || ok;
      }
    };

    let commitResult = { ok: false };
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      if (attempt > 0) {
        this.auditLedger.append('rotate_key_retry', sessionId, {
          phase: 'commit',
          rotationId,
          targetEpoch,
          attempt,
          missing: [
            !pending.commitAcks.source ? commitSession.sourceDevice : null,
            !pending.commitAcks.target ? commitSession.targetDevice : null,
          ].filter(Boolean),
        });
        if (retryDelayMs > 0) {
          await new Promise((r) => setTimeout(r, retryDelayMs));
        }
      }
      if (!this.sessionManager.getSession(sessionId)) {
        commitResult = { ok: false, aborted: true, reason: 'session_terminated' };
        break;
      }
      const waiterPromise = this._waitForAcks(pending, 'commitAcks', ackTimeoutMs);
      await sendCommit(attempt > 0);
      commitResult = await waiterPromise;
      if (commitResult.ok || commitResult.aborted || commitResult.deviceError) {
        break;
      }
    }

    if (!commitResult.ok) {
      const activeAtFail = this.sessionManager.getSession(sessionId);
      if (!activeAtFail || commitResult.aborted) {
        this.auditLedger.append('rotate_key_failed', sessionId, {
          rotationId,
          targetEpoch,
          error_code: 'SESSION_INVALID_DURING_COMMIT',
        });
        return {
          success: false,
          committed: false,
          rotationId,
          error: 'Session revoked during commit phase',
          error_code: 'SESSION_INVALID_DURING_COMMIT',
        };
      }

      const missing = [
        !pending.commitAcks.source ? activeAtFail.sourceDevice : null,
        !pending.commitAcks.target ? activeAtFail.targetDevice : null,
      ].filter(Boolean);
      const ackedBy = [
        pending.commitAcks.source ? activeAtFail.sourceDevice : null,
        pending.commitAcks.target ? activeAtFail.targetDevice : null,
      ].filter(Boolean);

      // Failed commit reconciliation -> terminate session and require re-authentication
      this.sessionManager.terminateSession(sessionId);
      const reauthMsg = {
        type: 'reauthentication_required',
        session_id: sessionId,
        reason: 'rotation_reconciliation_failed',
      };
      await this._safeNotify(activeAtFail.sourceDevice, reauthMsg);
      await this._safeNotify(activeAtFail.targetDevice, reauthMsg);

      this.auditLedger.append('rotate_key_reconciliation_failed', sessionId, {
        rotationId,
        targetEpoch,
        ackedBy,
        missing,
        terminated: true,
      });
      jsonLog(this.logger, 'error', 'rotation_reconciliation_failed', {
        session_id: sessionId,
        rotation_id: rotationId,
        target_epoch: targetEpoch,
        missing,
        terminated: true,
      });

      return {
        success: false,
        committed: false,
        terminated: true,
        rotationId,
        keyEpoch: targetEpoch,
        ackedBy,
        missing,
        error: 'Commit reconciliation failed; session terminated',
        error_code: 'COMMIT_RECONCILIATION_FAILED',
      };
    }

    // Both participants confirmed commit -> clear barrier and finalize
    const finalSession = this.sessionManager.getSession(sessionId);
    if (!finalSession) {
      return {
        success: false,
        committed: false,
        rotationId,
        error: 'Session revoked right after commit ACKs',
        error_code: 'SESSION_INVALID_BEFORE_COMMIT',
      };
    }
    finalSession.pendingRotation = null;
    finalSession.previousKey = null;
    finalSession.status = 'active';

    const latencyMs = performance.now() - t0;
    this._rotationLatenciesMs.push(latencyMs);
    this.auditLedger.append('rotate_key_committed', sessionId, {
      rotationId,
      keyEpoch: targetEpoch,
      suite: HYBRID_SUITE,
      sourceNonce,
      targetNonce,
      latencyMs,
    });
    jsonLog(this.logger, 'info', 'key_rotated', {
      session_id: sessionId,
      rotation_id: rotationId,
      key_epoch: targetEpoch,
      committed: true,
      success: true,
    });

    return {
      success: true,
      committed: true,
      rotationId,
      keyEpoch: targetEpoch,
      ackedBy: [finalSession.sourceDevice, finalSession.targetDevice],
      deliveredTo: [finalSession.sourceDevice, finalSession.targetDevice],
      missing: [],
      encryptedKeys: { source: encryptedSource, target: encryptedTarget },
    };
  }

  /**
   * rateLimitClient() — Section 6.5.
   */
  rateLimitClient(sessionId, limit) {
    let session;
    try {
      session = this._requireSession(sessionId);
    } catch (err) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'rate_limit',
        session_id: sessionId,
        error: err.message,
      });
      return { success: false, error: err.message };
    }

    const defaultLimit = thresholds.getActionParameters().rate_limit_default ?? 100;
    const appliedLimit = limit ?? defaultLimit;

    if (!this.rateLimiter) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'rate_limit',
        session_id: sessionId,
        error: 'Rate limiter unavailable',
      });
      return { success: false, error: 'Rate limiter unavailable' };
    }

    this.rateLimiter.setLimit(session.sourceDevice, appliedLimit);
    jsonLog(this.logger, 'info', 'rate_limit_set', {
      session_id: sessionId,
      device_id: session.sourceDevice,
      limit: appliedLimit,
    });

    return { success: true, deviceId: session.sourceDevice, limit: appliedLimit };
  }

  /**
   * blockIP() — Section 6.5. durationSeconds defaults to
   * action_parameters.block_duration_seconds (2 hours).
   */
  async blockIP(sessionId, durationSeconds) {
    let session;
    try {
      session = this._requireSession(sessionId);
    } catch (err) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'block_ip',
        session_id: sessionId,
        error: err.message,
      });
      return { success: false, error: err.message };
    }

    if (!this.blocklist) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'block_ip',
        session_id: sessionId,
        error: 'Blocklist unavailable',
      });
      return { success: false, error: 'Blocklist unavailable' };
    }

    if (!session.sourceIP) {
      jsonLog(this.logger, 'warn', 'action_failed', {
        action: 'block_ip',
        session_id: sessionId,
        error: 'Session has no sourceIP to block',
      });
      return { success: false, error: 'Session has no sourceIP to block' };
    }

    const alreadyBlocked = this.blocklist.isBlocked(session.sourceIP);
    const result = this.blocklist.addIP(session.sourceIP, {
      reason: 'dos_detected',
      sessionId,
      sourceDevice: session.sourceDevice,
      durationSeconds,
    });

    if (alreadyBlocked) {
      jsonLog(this.logger, 'info', 'ip_blocked', {
        session_id: sessionId,
        ip: session.sourceIP,
        note: 'already blocked, skipped duplicate',
      });
    } else {
      if (this.sessionManager) {
        this.sessionManager.terminateSessionsByIP(session.sourceIP);
      }
      jsonLog(this.logger, 'warn', 'ip_blocked', {
        session_id: sessionId,
        ip: session.sourceIP,
        reason: 'dos_detected',
        duration_seconds: durationSeconds ?? thresholds.getActionParameters().block_duration_seconds,
        expires_at: result.expiresAt ? new Date(result.expiresAt).toISOString() : undefined,
      });
    }

    if (!result.persisted) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'block_ip',
        session_id: sessionId,
        error: 'Blocklist save failed; IP blocked in memory only',
        error_code: 'BLOCKLIST_SAVE_FAILED',
      });
    }

    return { success: true, ip: session.sourceIP, expiresAt: result.expiresAt };
  }

  /**
   * forceReAuthentication() — Section 6.5.
   */
  async forceReAuthentication(sessionId) {
    let session;
    try {
      session = this._requireSession(sessionId);
    } catch (err) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'force_re_auth',
        session_id: sessionId,
        error: err.message,
      });
      return { success: false, error: err.message };
    }

    if (this.sessionManager) {
      this.sessionManager.terminateSession(sessionId);
    }

    if (this.webSocketServer) {
      const message = {
        type: 'reauthentication_required',
        session_id: sessionId,
        reason: 'security_escalation',
      };
      try {
        await this.webSocketServer.notifyDevice(session.sourceDevice, message);
        await this.webSocketServer.notifyDevice(session.targetDevice, message);
      } catch (err) {
        jsonLog(this.logger, 'error', 'action_failed', {
          action: 'force_re_auth',
          session_id: sessionId,
          error: 'WebSocket notification failed; session terminated anyway',
        });
      }
    }

    jsonLog(this.logger, 'warn', 'reauthentication_forced', { session_id: sessionId });
    return { success: true, sessionId };
  }

  /**
   * alertAdmin() / alertAdminUrgent() — Section 6.5.
   */
  async alertAdmin(sessionId, message, { urgent = false, threatScore } = {}) {
    const severity = urgent ? 'high' : 'medium';
    const alertId = `alert_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

    jsonLog(this.logger, 'warn', 'admin_alert', {
      session_id: sessionId,
      severity,
      message,
      threat_score: threatScore,
    });

    if (this.webSocketServer) {
      try {
        await this.webSocketServer.notifyDevice('__dashboard__', {
          type: 'admin_alert',
          alert_id: alertId,
          severity,
          message,
          session_id: sessionId,
          timestamp: nowIso(),
        });
      } catch (err) {
        jsonLog(this.logger, 'warn', 'action_failed', {
          action: 'alert_admin',
          session_id: sessionId,
          error: 'Dashboard WebSocket unavailable; alert written to log only',
        });
      }
    }

    return { success: true, alertId };
  }

  async alertAdminUrgent(sessionId, message, opts = {}) {
    return this.alertAdmin(sessionId, message, { ...opts, urgent: true });
  }

  /**
   * enableVerboseLogging() — Section 6.5.
   */
  enableVerboseLogging(sessionId) {
    if (this.sessionManager && typeof this.sessionManager.setLogLevel === 'function') {
      this.sessionManager.setLogLevel(sessionId, 'debug');
    }
    jsonLog(this.logger, 'info', 'verbose_logging_enabled', { session_id: sessionId });
    return { success: true, sessionId };
  }

  /**
   * reduceKeyLifetime() — Section 6.5. lifetimeSeconds defaults based on
   * the current level's mapping (ORANGE=60s, RED=30s).
   */
  reduceKeyLifetime(sessionId, lifetimeSeconds) {
    let session;
    try {
      session = this._requireSession(sessionId);
    } catch (err) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'reduce_lifetime',
        session_id: sessionId,
        error: err.message,
      });
      return { success: false, error: err.message };
    }

    const newExpiry = Date.now() + lifetimeSeconds * 1000;
    if (this.sessionManager) {
      this.sessionManager.updateExpiry(sessionId, newExpiry);
    }

    jsonLog(this.logger, 'info', 'key_lifetime_reduced', {
      session_id: sessionId,
      lifetime_seconds: lifetimeSeconds,
    });

    return { success: true, sessionId, newExpiry };
  }

  /**
   * fullSessionReset() — Section 6.5 (Nuclear Option).
   * Triggered when threat_score > 0.85 AND level === "red" (Section 6.4).
   */
  async fullSessionReset(sessionId) {
    let session;
    try {
      session = this._requireSession(sessionId);
    } catch (err) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'full_session_reset',
        session_id: sessionId,
        error: err.message,
      });
      return { success: false, error: err.message };
    }

    try {
      if (this.sessionManager) {
        this.sessionManager.terminateAllSessionsForDevice(session.sourceDevice);
        this.sessionManager.terminateAllSessionsForDevice(session.targetDevice);
      }
      if (this.blocklist) {
        if (session.sourceIP) {
          this.blocklist.addIP(session.sourceIP, { reason: 'severe_threat_detected', sessionId });
        }
        if (session.targetIP) {
          this.blocklist.addIP(session.targetIP, { reason: 'severe_threat_detected', sessionId });
        }
      }
      if (this.deviceRegistry) {
        this.deviceRegistry.clearRegistration(session.sourceDevice);
        this.deviceRegistry.clearRegistration(session.targetDevice);
      }
    } catch (err) {
      jsonLog(this.logger, 'error', 'action_failed', {
        action: 'full_session_reset',
        session_id: sessionId,
        error: err.message,
      });
      // Continue — Section 6.8: "attempt to continue" on failure
    }

    jsonLog(this.logger, 'critical', 'full_reset_executed', {
      session_id: sessionId,
      source_device: session.sourceDevice,
      target_device: session.targetDevice,
      reason: 'severe_threat_detected',
    });

    return { success: true, sourceDevice: session.sourceDevice, targetDevice: session.targetDevice };
  }
}

module.exports = { ActionExecutor, KEY_LIFETIME_SECONDS };
