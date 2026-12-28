'use strict';

const crypto = require('crypto');
const express = require('express');
const { SUITE_CLASSIC_01, encodeSuites, validateDeviceId, extractRawPublicKey } = require('../crypto/classicProtocol');

const RESERVED_DEVICE_IDS = new Set(['__monitor__', '__dashboard__', 'gateway']);

function isLoopback(ip) {
  if (!ip) return false;
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

function fingerprintPublicKey(pub) {
  if (!pub) return null;
  return crypto.createHash('sha256').update(String(pub)).digest('hex').slice(0, 16);
}

/**
 * Bounded fixed-window rate limiter (zero external deps, C-02 §3.3).
 * Never lets arbitrary keys exhaust memory: prunes expired windows first,
 * then rejects new keys safely when at capacity.
 */
class FixedWindowRateLimiter {
  constructor({ windowMs = 60000, maxRequests = 30, maxKeys = 2000 } = {}) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.maxKeys = maxKeys;
    this.buckets = new Map();
  }

  _prune(now) {
    for (const [k, entry] of this.buckets.entries()) {
      if (now >= entry.resetAt) {
        this.buckets.delete(k);
      }
    }
  }

  check(key, now = Date.now()) {
    const entry = this.buckets.get(key);
    if (entry && now < entry.resetAt) {
      if (entry.count >= this.maxRequests) {
        return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
      }
      entry.count += 1;
      return { allowed: true };
    }
    if (this.buckets.size >= this.maxKeys) {
      this._prune(now);
    }
    if (this.buckets.size >= this.maxKeys) {
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil(this.windowMs / 1000)) };
    }
    this.buckets.set(key, { count: 1, resetAt: now + this.windowMs });
    return { allowed: true };
  }
}

function createApiRouter(deps = {}) {
  const {
    deviceRegistry,
    sessionManager,
    entropyClient,
    pipeline,
    webSocketServer,
    eventBus,
    logger,
  } = deps;

  const router = express.Router();

  const registerIpLimiter = new FixedWindowRateLimiter(deps.registerIpLimit || { windowMs: 60000, maxRequests: 60, maxKeys: 2000 });
  const challengeIpLimiter = new FixedWindowRateLimiter(deps.challengeIpLimit || { windowMs: 60000, maxRequests: 60, maxKeys: 2000 });
  const challengeDeviceLimiter = new FixedWindowRateLimiter(deps.challengeDeviceLimit || { windowMs: 60000, maxRequests: 20, maxKeys: 2000 });

  const emit = (payload) => {
    if (eventBus) {
      eventBus.emitEvent(payload);
    }
  };

  // POST /api/device/register
  router.post('/device/register', (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
    const ip = (req.socket && req.socket.remoteAddress) || req.ip || 'unknown';
    const ipRate = registerIpLimiter.check(ip);
    if (!ipRate.allowed) {
      res.set('Retry-After', String(ipRate.retryAfterSec));
      return res.status(429).json({ error: 'Too many registration requests', reason: 'rate_limit_exceeded', requestId });
    }
    const { deviceId, publicKey, metadata } = req.body || {};

    emit({
      category: 'DEVICE',
      event: 'REGISTER_REQUEST',
      direction: 'incoming',
      requestId,
      deviceId: deviceId || null,
    });

    if (!deviceId || !publicKey) {
      return res.status(400).json({ error: 'deviceId and publicKey are required', requestId });
    }

    if (typeof deviceId !== 'string' || RESERVED_DEVICE_IDS.has(deviceId.toLowerCase())) {
      emit({
        level: 'WARN',
        category: 'SECURITY',
        event: 'REGISTER_RESERVED_ID_REJECTED',
        direction: 'outgoing',
        requestId,
        deviceId: typeof deviceId === 'string' ? deviceId : null,
        details: { reason: 'reserved_device_id' },
      });
      return res.status(403).json({
        error: `Device ID '${deviceId}' is reserved for internal Gateway use`,
        reason: 'reserved_device_id',
        requestId,
      });
    }

    try {
      validateDeviceId(deviceId, 'deviceId');
    } catch (err) {
      return res.status(400).json({
        error: err.message,
        reason: 'invalid_device_id',
        requestId,
      });
    }

    try {
      extractRawPublicKey(publicKey, 'ed25519');
    } catch (err) {
      return res.status(400).json({
        error: `Invalid Ed25519 public key: ${err.message}`,
        reason: 'invalid_public_key',
        requestId,
      });
    }

    let record;
    try {
      record = deviceRegistry.registerDevice(deviceId, publicKey, metadata || {});
    } catch (err) {
      if (err && err.code === 'PUBLIC_KEY_CONFLICT') {
        emit({
          level: 'WARN',
          category: 'DEVICE',
          event: 'REGISTER_CONFLICT_REJECTED',
          direction: 'outgoing',
          requestId,
          deviceId,
          details: { reason: 'public_key_conflict' },
        });
        return res.status(409).json({
          error: err.message,
          reason: 'public_key_conflict',
          requestId,
        });
      }
      if (err && (err.code === 'RESERVED_DEVICE_ID' || err.code === 'INVALID_DEVICE_ID' || err.code === 'INVALID_PUBLIC_KEY')) {
        return res.status(err.code === 'RESERVED_DEVICE_ID' ? 403 : 400).json({
          error: err.message,
          reason: err.code.toLowerCase(),
          requestId,
        });
      }
      throw err;
    }
    emit({
      category: 'DEVICE',
      event: 'REGISTER_SUCCESS',
      direction: 'outgoing',
      requestId,
      deviceId,
      details: { role: (metadata && metadata.role) || 'iot-device' },
    });

    if (logger) {
      logger.info('Device registered', { deviceId, requestId });
    }
    return res.status(201).json({
      status: 'registered',
      requestId,
      device: {
        deviceId: record.deviceId,
        metadata: record.metadata,
        registeredAt: record.registeredAt,
        lastSeen: record.lastSeen,
      },
    });
  });

  // POST /api/device/challenge — single-use random challenge for Ed25519 auth (fail-closed EntropyClient)
  router.post('/device/challenge', async (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
    const ip = (req.socket && req.socket.remoteAddress) || req.ip || 'unknown';
    const ipRate = challengeIpLimiter.check(ip);
    if (!ipRate.allowed) {
      res.set('Retry-After', String(ipRate.retryAfterSec));
      return res.status(429).json({ error: 'Too many challenge requests', reason: 'rate_limit_exceeded', requestId });
    }
    const { deviceId } = req.body || {};
    if (!deviceId) {
      return res.status(400).json({ error: 'deviceId is required', requestId });
    }
    try {
      validateDeviceId(deviceId, 'deviceId');
    } catch (err) {
      return res.status(400).json({ error: err.message, reason: 'invalid_device_id', requestId });
    }
    if (!deviceRegistry.hasDevice(deviceId)) {
      emit({
        category: 'AUTH',
        event: 'CHALLENGE_REJECTED',
        direction: 'outgoing',
        requestId,
        deviceId,
        details: { reason: 'unknown_device' },
      });
      return res.status(404).json({ error: 'Device not registered', requestId });
    }
    // C2-R2 §3.1: Per-device limiter runs ONLY after device existence check, scoped by (IP, deviceId)
    const devRate = challengeDeviceLimiter.check(`${ip}:${deviceId}`);
    if (!devRate.allowed) {
      res.set('Retry-After', String(devRate.retryAfterSec));
      return res.status(429).json({ error: 'Too many challenge requests for device', reason: 'rate_limit_exceeded', requestId });
    }

    if (!entropyClient) {
      emit({
        level: 'ERROR',
        category: 'AUTH',
        event: 'CHALLENGE_ISSUE_FAILED',
        direction: 'outgoing',
        requestId,
        deviceId,
        details: { reason: 'entropy_unavailable' },
      });
      return res.status(503).json({
        error: 'Entropy service client is not configured',
        reason: 'entropy_unavailable',
        requestId,
      });
    }

    let challenge;
    try {
      const nonceBytes = await entropyClient.getRandomBytes(32);
      challenge = sessionManager.issueChallenge(deviceId, nonceBytes);
    } catch (err) {
      if (err && err.code === 'DEVICE_CHALLENGE_CAPACITY_EXCEEDED') {
        return res.status(429).json({
          error: err.message,
          reason: 'challenge_capacity_exceeded',
          requestId,
        });
      }
      emit({
        level: 'ERROR',
        category: 'AUTH',
        event: 'CHALLENGE_ISSUE_FAILED',
        direction: 'outgoing',
        requestId,
        deviceId,
        details: { reason: 'entropy_unavailable', error: err.message },
      });
      return res.status(503).json({
        error: 'Failed to generate authentication challenge from Entropy service',
        reason: 'entropy_unavailable',
        requestId,
      });
    }

    emit({
      category: 'AUTH',
      event: 'CHALLENGE_ISSUED',
      direction: 'outgoing',
      requestId,
      deviceId,
      details: { challengeId: challenge.challengeId, expiresAt: challenge.expiresAt },
    });
    return res.status(200).json({ requestId, ...challenge });
  });

  // POST /api/device/authenticate — Ed25519 signature verification + C5 single-use WS token issuance
  router.post('/device/authenticate', async (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
    const { deviceId, signature, challengeId } = req.body || {};
    if (!deviceId || !signature) {
      return res.status(400).json({ error: 'deviceId and signature are required', requestId });
    }

    const publicKey = deviceRegistry.getPublicKey(deviceId);
    if (!publicKey) {
      emit({
        category: 'AUTH',
        event: 'AUTH_FAILED',
        direction: 'outgoing',
        requestId,
        deviceId,
        details: { reason: 'unknown_device' },
      });
      return res.status(404).json({ error: 'Device not registered', requestId });
    }

    const result = sessionManager.verifyChallengeSignature(deviceId, signature, publicKey, challengeId || null);
    if (!result.ok) {
      emit({
        category: 'AUTH',
        event: 'AUTH_FAILED',
        direction: 'outgoing',
        requestId,
        deviceId,
        details: { reason: result.reason },
      });
      return res.status(401).json({
        authenticated: false,
        reason: result.reason,
        requestId,
      });
    }

    // C5 + C-02: Issue 32-byte opaque CSPRNG hex WS token and REST session-request token via fail-closed EntropyClient
    let wsToken = null;
    let restToken = null;
    if (!entropyClient) {
      return res.status(503).json({
        authenticated: false,
        reason: 'entropy_unavailable',
        error: 'Entropy service client is not configured',
        requestId,
      });
    }
    try {
      const tokenBytes = await entropyClient.getRandomBytes(32);
      wsToken = sessionManager.issueWsToken(deviceId, tokenBytes, 30);
      if (typeof sessionManager.issueRestToken === 'function') {
        const restBytes = await entropyClient.getRandomBytes(32);
        restToken = sessionManager.issueRestToken(deviceId, restBytes);
      }
    } catch (err) {
      emit({
        level: 'ERROR',
        category: 'AUTH',
        event: 'WS_TOKEN_ISSUE_FAILED',
        direction: 'outgoing',
        requestId,
        deviceId,
        details: { reason: 'entropy_unavailable', error: err.message },
      });
      return res.status(503).json({
        authenticated: false,
        reason: 'entropy_unavailable',
        error: 'Failed to generate WebSocket authentication token from Entropy service',
        requestId,
      });
    }

    deviceRegistry.updateLastSeen(deviceId);
    emit({
      category: 'AUTH',
      event: 'SIGNATURE_VERIFIED',
      direction: 'outgoing',
      requestId,
      deviceId,
      details: { challengeId: result.challengeId, method: 'ed25519', wsTokenExpiresAt: wsToken.expiresAt },
    });
    return res.status(200).json({
      authenticated: true,
      deviceId,
      challengeId: result.challengeId,
      wsToken: wsToken.token,
      wsTokenExpiresAt: wsToken.expiresAt,
      wsTokenTtlSeconds: wsToken.ttlSeconds,
      ...(restToken ? { restToken: restToken.token, restTokenExpiresAt: restToken.expiresAt } : {}),
      requestId,
    });
  });

  // POST /api/session/request — enforce auth, validate offered_suites, arbitrate crossed handshakes (NO Gateway traffic keys)
  router.post('/session/request', async (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
    const { sourceDevice, targetDevice, sourceIP, targetIP } = req.body || {};
    const offeredSuites = req.body && (req.body.offered_suites || req.body.offeredSuites)
      ? (req.body.offered_suites || req.body.offeredSuites)
      : [SUITE_CLASSIC_01];

    if (!sourceDevice || !targetDevice) {
      return res.status(400).json({ error: 'sourceDevice and targetDevice are required', requestId });
    }

    // C-02 §3.1: Require authenticated source-device bearer token matching sourceDevice
    const authHeader = req.headers && req.headers.authorization;
    if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
      emit({
        level: 'WARN',
        category: 'SECURITY',
        event: 'SESSION_REQUEST_UNAUTHORIZED',
        direction: 'outgoing',
        requestId,
        deviceId: sourceDevice,
        details: { reason: 'missing_authorization_bearer' },
      });
      return res.status(401).json({
        error: 'Authorization: Bearer <restToken> is required',
        reason: 'missing_authorization_bearer',
        requestId,
      });
    }
    const bearer = authHeader.slice('Bearer '.length).trim();
    const restAuth = typeof sessionManager.validateRestToken === 'function'
      ? sessionManager.validateRestToken(bearer)
      : { ok: false, reason: 'auth_unavailable' };
    if (!restAuth.ok) {
      emit({
        level: 'WARN',
        category: 'SECURITY',
        event: 'SESSION_REQUEST_UNAUTHORIZED',
        direction: 'outgoing',
        requestId,
        deviceId: sourceDevice,
        details: { reason: restAuth.reason },
      });
      return res.status(401).json({
        error: `Invalid REST token: ${restAuth.reason}`,
        reason: restAuth.reason,
        requestId,
      });
    }
    if (restAuth.deviceId !== sourceDevice) {
      emit({
        level: 'WARN',
        category: 'SECURITY',
        event: 'SESSION_REQUEST_IMPERSONATION_REJECTED',
        direction: 'outgoing',
        requestId,
        deviceId: restAuth.deviceId,
        details: { claimedSource: sourceDevice, reason: 'source_device_mismatch' },
      });
      return res.status(403).json({
        error: 'Authenticated device does not match sourceDevice',
        reason: 'source_device_mismatch',
        requestId,
      });
    }

    const reject = (status, reason, message, extra = {}) => {
      emit({
        level: 'WARN',
        category: 'SESSION',
        event: 'SESSION_REJECTED',
        direction: 'outgoing',
        requestId,
        deviceId: sourceDevice,
        details: { targetDevice, reason, ...extra },
      });
      return res.status(status).json({ error: message, reason, requestId, ...extra });
    };

    try {
      encodeSuites(offeredSuites);
    } catch (err) {
      return reject(400, 'invalid_offered_suites', err.message);
    }
    if (!offeredSuites.includes(SUITE_CLASSIC_01)) {
      return reject(400, 'unsupported_suite', `Only ${SUITE_CLASSIC_01} is supported in V1`);
    }

    if (!deviceRegistry.hasDevice(sourceDevice)) {
      return reject(403, 'source_unregistered', `Source device '${sourceDevice}' is not registered`);
    }
    if (!sessionManager.isAuthenticated(sourceDevice)) {
      return reject(403, 'source_unauthenticated', `Source device '${sourceDevice}' is not authenticated`);
    }
    if (targetDevice !== 'gateway') {
      if (!deviceRegistry.hasDevice(targetDevice)) {
        return reject(403, 'target_unregistered', `Target device '${targetDevice}' is not registered`);
      }
      if (!sessionManager.isAuthenticated(targetDevice)) {
        return reject(403, 'target_unauthenticated', `Target device '${targetDevice}' is not authenticated`);
      }
    }

    const sourcePub = deviceRegistry.getPublicKey(sourceDevice);
    const targetPub = deviceRegistry.getPublicKey(targetDevice);

    // M3: Gateway creates session METADATA only — NEVER generates endpoint traffic keys.
    const arb = sessionManager.createSessionWithArbitration({
      sourceDevice,
      targetDevice,
      sourceIP: sourceIP || req.ip || null,
      targetIP: targetIP || null,
      sourcePublicKey: sourcePub,
      targetPublicKey: targetPub,
      offeredSuites,
    });

    if (!arb.ok) {
      const extra = {};
      if (arb.existingSessionId) extra.existingSessionId = arb.existingSessionId;
      if (arb.winningSessionId) extra.winningSessionId = arb.winningSessionId;
      if (arb.losingSessionId) extra.losingSessionId = arb.losingSessionId;
      return reject(409, arb.reason, `Session request rejected: ${arb.reason}`, extra);
    }

    const { session, superseded } = arb;

    // Notify both endpoints if an existing pending handshake lost crossed-handshake arbitration
    if (superseded && webSocketServer) {
      const supersededMsg = {
        type: 'handshake_superseded_by_peer',
        session_id: superseded.sessionId,
        winning_session_id: session.sessionId,
        reason: 'handshake_superseded_by_peer',
      };
      Promise.resolve(webSocketServer.notifyDevice(superseded.sourceDevice, supersededMsg)).catch(() => {});
      Promise.resolve(webSocketServer.notifyDevice(superseded.targetDevice, supersededMsg)).catch(() => {});
      emit({
        level: 'INFO',
        category: 'SESSION',
        event: 'HANDSHAKE_SUPERSEDED',
        direction: 'internal',
        requestId,
        sessionId: superseded.sessionId,
        details: { winningSessionId: session.sessionId },
      });
    }

    emit({
      category: 'SESSION',
      event: 'SESSION_REQUEST_ACCEPTED',
      direction: 'outgoing',
      requestId,
      deviceId: sourceDevice,
      sessionId: session.sessionId,
      details: { targetDevice, suite: SUITE_CLASSIC_01, epoch: 1 },
    });

    return res.status(201).json({
      requestId,
      sessionId: session.sessionId,
      sourceDevice: session.sourceDevice,
      targetDevice: session.targetDevice,
      suite: SUITE_CLASSIC_01,
      offeredSuites,
      epoch: 1,
      peerEd25519PublicKey: targetPub || null,
      handshakeState: session.handshakeState,
      expiresAt: new Date(session.expiresAt).toISOString(),
      lifetimeSeconds: session.lifetimeSeconds,
      rotationCount: session.rotationCount,
    });
  });

  const requireLocalAdmin = (req, res, next) => {
    const ip = req.socket ? req.socket.remoteAddress : req.ip;
    if (!isLoopback(ip)) {
      emit({
        level: 'WARN',
        category: 'SECURITY',
        event: 'UNAUTHORIZED_ADMIN_REQUEST',
        direction: 'incoming',
        details: { path: req.originalUrl, ip },
      });
      return res.status(403).json({ error: 'Administrative endpoint restricted to localhost' });
    }
    return next();
  };

  // GET /api/devices (localhost admin only — C-02 §3.2)
  router.get('/devices', requireLocalAdmin, (_req, res) => {
    const devices = deviceRegistry
      ? deviceRegistry.listDevices().map((d) => ({
          deviceId: d.deviceId,
          metadata: d.metadata,
          publicKeyFingerprint: fingerprintPublicKey(d.publicKey),
          registeredAt: d.registeredAt,
          lastSeen: d.lastSeen,
          authenticated: sessionManager ? sessionManager.isAuthenticated(d.deviceId) : false,
          connected: webSocketServer ? webSocketServer.clients.has(d.deviceId) : false,
        }))
      : [];
    res.json({ devices });
  });

  // POST /api/devices/nuke (localhost admin only — unregisters all IoT devices & clears sessions/auth)
  router.post('/devices/nuke', requireLocalAdmin, (_req, res) => {
    const devices = deviceRegistry ? deviceRegistry.listDevices() : [];
    let socketsClosed = 0;
    if (webSocketServer) {
      for (const [id, set] of Array.from(webSocketServer.clients.entries())) {
        if (id === '__monitor__' || id === '__dashboard__') continue;
        for (const ws of Array.from(set)) {
          ws.close();
          socketsClosed += 1;
        }
      }
    }
    const sessionsTerminated = sessionManager ? sessionManager.sessions.size : 0;
    if (sessionManager) {
      sessionManager.sessions.clear();
      sessionManager.challenges.clear();
      if (sessionManager.authenticatedDevices) {
        sessionManager.authenticatedDevices.clear();
      }
      if (typeof sessionManager.clearAllWsTokens === 'function') {
        sessionManager.clearAllWsTokens();
      }
    }
    for (const d of devices) {
      deviceRegistry.removeDevice(d.deviceId);
    }
    emit({
      level: 'WARN',
      category: 'DEVICE',
      event: 'DEVICES_NUKED',
      direction: 'internal',
      details: { devicesRemoved: devices.length, sessionsTerminated, socketsClosed },
    });
    return res.json({
      status: 'nuked',
      devicesRemoved: devices.length,
      sessionsTerminated,
      socketsClosed,
    });
  });

  // GET /api/devices/:deviceId (localhost admin only — C-02 §3.2)
  router.get('/devices/:deviceId', requireLocalAdmin, (req, res) => {
    const { deviceId } = req.params;
    const d = deviceRegistry ? deviceRegistry.getDevice(deviceId) : null;
    if (!d) {
      return res.status(404).json({ error: `Device '${deviceId}' not found` });
    }
    const sessions = sessionManager
      ? sessionManager.listSessions().filter((s) => s.sourceDevice === deviceId || s.targetDevice === deviceId)
      : [];
    return res.json({
      deviceId: d.deviceId,
      metadata: d.metadata,
      publicKeyFingerprint: fingerprintPublicKey(d.publicKey),
      registeredAt: d.registeredAt,
      lastSeen: d.lastSeen,
      authenticated: sessionManager ? sessionManager.isAuthenticated(deviceId) : false,
      connected: webSocketServer ? webSocketServer.clients.has(deviceId) : false,
      activeSessions: sessions,
    });
  });

  // POST /api/devices/:deviceId/disconnect (localhost admin only)
  router.post('/devices/:deviceId/disconnect', requireLocalAdmin, (req, res) => {
    const { deviceId } = req.params;
    if (!deviceRegistry || !deviceRegistry.hasDevice(deviceId)) {
      return res.status(404).json({ error: `Device '${deviceId}' not found` });
    }
    let closed = 0;
    if (webSocketServer && webSocketServer.clients.has(deviceId)) {
      for (const ws of Array.from(webSocketServer.clients.get(deviceId))) {
        ws.close();
        closed += 1;
      }
    }
    emit({
      category: 'DEVICE',
      event: 'DEVICE_DISCONNECTED_ADMIN',
      direction: 'internal',
      deviceId,
      details: { socketsClosed: closed },
    });
    return res.json({ status: 'disconnected', deviceId, socketsClosed: closed });
  });

  // POST /api/devices/:deviceId/revoke (localhost admin only)
  router.post('/devices/:deviceId/revoke', requireLocalAdmin, (req, res) => {
    const { deviceId } = req.params;
    if (!deviceRegistry || !deviceRegistry.hasDevice(deviceId)) {
      return res.status(404).json({ error: `Device '${deviceId}' not found` });
    }
    if (webSocketServer && webSocketServer.clients.has(deviceId)) {
      for (const ws of Array.from(webSocketServer.clients.get(deviceId))) {
        ws.close();
      }
    }
    const sessionsTerminated = sessionManager ? sessionManager.terminateAllSessionsForDevice(deviceId) : 0;
    const wsTokensRevoked = sessionManager && typeof sessionManager.revokeWsTokensForDevice === 'function'
      ? sessionManager.revokeWsTokensForDevice(deviceId)
      : 0;
    if (sessionManager && typeof sessionManager.revokeRestTokensForDevice === 'function') {
      sessionManager.revokeRestTokensForDevice(deviceId);
    }
    if (sessionManager && sessionManager.authenticatedDevices) {
      sessionManager.authenticatedDevices.delete(deviceId);
    }
    deviceRegistry.removeDevice(deviceId);
    emit({
      level: 'WARN',
      category: 'DEVICE',
      event: 'DEVICE_REVOKED',
      direction: 'internal',
      deviceId,
      details: { sessionsTerminated, wsTokensRevoked },
    });
    return res.json({ status: 'revoked', deviceId, sessionsTerminated, wsTokensRevoked });
  });

  // GET /api/devices/:deviceId/sessions (localhost admin only — C-02 §3.2)
  router.get('/devices/:deviceId/sessions', requireLocalAdmin, (req, res) => {
    const { deviceId } = req.params;
    const sessions = sessionManager
      ? sessionManager.listSessions().filter((s) => s.sourceDevice === deviceId || s.targetDevice === deviceId)
      : [];
    res.json({ deviceId, sessions });
  });

  // GET /api/sessions (localhost admin only — C-02 §3.2)
  router.get('/sessions', requireLocalAdmin, (_req, res) => {
    res.json({ sessions: sessionManager ? sessionManager.listSessions() : [] });
  });

  // GET /api/sessions/:sessionId (localhost admin only — C-02 §3.2)
  router.get('/sessions/:sessionId', requireLocalAdmin, (req, res) => {
    const { sessionId } = req.params;
    const s = sessionManager ? sessionManager.getSession(sessionId) : null;
    if (!s) {
      return res.status(404).json({ error: `Session '${sessionId}' not found` });
    }
    return res.json({
      sessionId: s.sessionId,
      sourceDevice: s.sourceDevice,
      targetDevice: s.targetDevice,
      suite: s.suite || null,
      rotationCount: s.rotationCount,
      status: s.status,
      createdAt: new Date(s.createdAt).toISOString(),
      expiresAt: new Date(s.expiresAt).toISOString(),
      remainingSeconds: Math.max(0, Math.round((s.expiresAt - Date.now()) / 1000)),
    });
  });

  // POST /api/sessions/:sessionId/terminate (localhost admin only)
  router.post('/sessions/:sessionId/terminate', requireLocalAdmin, (req, res) => {
    const { sessionId } = req.params;
    const ok = sessionManager ? sessionManager.terminateSession(sessionId) : false;
    if (!ok) {
      return res.status(404).json({ error: `Session '${sessionId}' not found` });
    }
    emit({
      level: 'WARN',
      category: 'SESSION',
      event: 'SESSION_TERMINATED',
      direction: 'internal',
      sessionId,
    });
    return res.json({ status: 'terminated', sessionId });
  });

  // GET /api/events — recent Gateway events (localhost admin only — C-02 §3.2)
  router.get('/events', requireLocalAdmin, (req, res) => {
    if (!eventBus) {
      return res.json({ events: [] });
    }
    const { category, deviceId, sessionId, messageId, level, limit } = req.query || {};
    res.json({
      events: eventBus.getRecent({ category, deviceId, sessionId, messageId, level, limit }),
    });
  });

  // GET /api/dashboard/summary (localhost admin only — C-02 §3.2)
  router.get('/dashboard/summary', requireLocalAdmin, (_req, res) => {
    const blocklistEntries = pipeline && pipeline.blocklist && pipeline.blocklist.entries instanceof Map
      ? Array.from(pipeline.blocklist.entries.entries())
      : [];

    res.json({
      devices: deviceRegistry ? deviceRegistry.listDevices().length : 0,
      activeSessions: sessionManager ? sessionManager.getActiveCount() : 0,
      blockedIPs: blocklistEntries.length,
      connectedWebSockets: webSocketServer ? webSocketServer.getConnectedCount() : 0,
      metrics: pipeline ? pipeline.getMetrics() : null,
      timestamp: new Date().toISOString(),
    });
  });

  // GET /api/dashboard/sessions (localhost admin only — C-02 §3.2)
  router.get('/dashboard/sessions', requireLocalAdmin, (_req, res) => {
    res.json({
      sessions: sessionManager ? sessionManager.listSessions() : [],
    });
  });

  // GET /api/dashboard/blocklist (localhost admin only — C-02 §3.2)
  router.get('/dashboard/blocklist', requireLocalAdmin, (_req, res) => {
    const entries = pipeline && pipeline.blocklist && pipeline.blocklist.entries instanceof Map
      ? Array.from(pipeline.blocklist.entries.entries()).map(([ip, entry]) => ({ ip, ...entry }))
      : [];
    res.json({ blocklist: entries });
  });

  // DELETE /api/dashboard/blocklist/:ip (localhost admin only — C-02 §3.2)
  router.delete('/dashboard/blocklist/:ip', requireLocalAdmin, (req, res) => {
    const ip = req.params.ip;
    if (!pipeline || !pipeline.blocklist) {
      return res.status(503).json({ error: 'Blocklist unavailable' });
    }
    const result = pipeline.blocklist.removeIP(ip);
    if (!result || !result.removed) {
      return res.status(404).json({ error: `IP ${ip} not found in blocklist` });
    }
    emit({
      category: 'SECURITY',
      event: 'IP_UNBLOCKED',
      direction: 'internal',
      details: { ip },
    });
    return res.json({ status: 'unblocked', ip });
  });

  return router;
}

module.exports = {
  createApiRouter,
};
