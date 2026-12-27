'use strict';

const crypto = require('crypto');
const express = require('express');

function isLoopback(ip) {
  if (!ip) return false;
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

function fingerprintPublicKey(pub) {
  if (!pub) return null;
  return crypto.createHash('sha256').update(String(pub)).digest('hex').slice(0, 16);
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

  const emit = (payload) => {
    if (eventBus) {
      eventBus.emitEvent(payload);
    }
  };

  // POST /api/device/register
  router.post('/device/register', (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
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

    const record = deviceRegistry.registerDevice(deviceId, publicKey, metadata || {});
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

  // POST /api/device/challenge — single-use random challenge for Ed25519 auth
  router.post('/device/challenge', (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
    const { deviceId } = req.body || {};
    if (!deviceId) {
      return res.status(400).json({ error: 'deviceId is required', requestId });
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

    const challenge = sessionManager.issueChallenge(deviceId);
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

  // POST /api/device/authenticate — Ed25519 signature verification
  router.post('/device/authenticate', (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
    const { deviceId, signature } = req.body || {};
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

    const result = sessionManager.verifyChallengeSignature(deviceId, signature, publicKey);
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

    deviceRegistry.updateLastSeen(deviceId);
    emit({
      category: 'AUTH',
      event: 'SIGNATURE_VERIFIED',
      direction: 'outgoing',
      requestId,
      deviceId,
      details: { challengeId: result.challengeId, method: 'ed25519' },
    });
    return res.status(200).json({
      authenticated: true,
      deviceId,
      challengeId: result.challengeId,
      requestId,
    });
  });

  // POST /api/session/request — enforce authoritative registration + auth checks
  router.post('/session/request', async (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
    const { sourceDevice, targetDevice, sourceIP, targetIP } = req.body || {};
    if (!sourceDevice || !targetDevice) {
      return res.status(400).json({ error: 'sourceDevice and targetDevice are required', requestId });
    }

    const reject = (status, reason, message) => {
      emit({
        level: 'WARN',
        category: 'SESSION',
        event: 'SESSION_REJECTED',
        direction: 'outgoing',
        requestId,
        deviceId: sourceDevice,
        details: { targetDevice, reason },
      });
      return res.status(status).json({ error: message, reason, requestId });
    };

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

    let sessionKey = null;
    if (entropyClient) {
      try {
        sessionKey = await entropyClient.getRandomBytes(32);
      } catch (_err) {
        sessionKey = null;
      }
    }

    const session = sessionManager.createSession({
      sourceDevice,
      targetDevice,
      sourceIP: sourceIP || req.ip || null,
      targetIP: targetIP || null,
      sourcePublicKey: sourcePub,
      targetPublicKey: targetPub,
      sessionKey,
    });

    const challenge = sessionManager.issueChallenge(sourceDevice);
    emit({
      category: 'SESSION',
      event: 'SESSION_ESTABLISHED',
      direction: 'outgoing',
      requestId,
      deviceId: sourceDevice,
      sessionId: session.sessionId,
      details: { targetDevice, suite: 'KAIROS-HYBRID-01' },
    });

    return res.status(201).json({
      requestId,
      sessionId: session.sessionId,
      sourceDevice: session.sourceDevice,
      targetDevice: session.targetDevice,
      suite: 'KAIROS-HYBRID-01',
      expiresAt: new Date(session.expiresAt).toISOString(),
      lifetimeSeconds: session.lifetimeSeconds,
      rotationCount: session.rotationCount,
      challenge,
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

  // GET /api/devices
  router.get('/devices', (_req, res) => {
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

  // GET /api/devices/:deviceId
  router.get('/devices/:deviceId', (req, res) => {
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
      details: { sessionsTerminated },
    });
    return res.json({ status: 'revoked', deviceId, sessionsTerminated });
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

  // GET /api/devices/:deviceId/sessions
  router.get('/devices/:deviceId/sessions', (req, res) => {
    const { deviceId } = req.params;
    const sessions = sessionManager
      ? sessionManager.listSessions().filter((s) => s.sourceDevice === deviceId || s.targetDevice === deviceId)
      : [];
    res.json({ deviceId, sessions });
  });

  // GET /api/sessions
  router.get('/sessions', (_req, res) => {
    res.json({ sessions: sessionManager ? sessionManager.listSessions() : [] });
  });

  // GET /api/sessions/:sessionId
  router.get('/sessions/:sessionId', (req, res) => {
    const { sessionId } = req.params;
    const s = sessionManager ? sessionManager.getSession(sessionId) : null;
    if (!s) {
      return res.status(404).json({ error: `Session '${sessionId}' not found` });
    }
    return res.json({
      sessionId: s.sessionId,
      sourceDevice: s.sourceDevice,
      targetDevice: s.targetDevice,
      suite: 'KAIROS-HYBRID-01',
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

  // GET /api/events — recent Gateway events (localhost diagnostic tooling)
  router.get('/events', (req, res) => {
    if (!eventBus) {
      return res.json({ events: [] });
    }
    const { category, deviceId, sessionId, messageId, level, limit } = req.query || {};
    res.json({
      events: eventBus.getRecent({ category, deviceId, sessionId, messageId, level, limit }),
    });
  });

  // GET /api/dashboard/summary
  router.get('/dashboard/summary', (_req, res) => {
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

  // GET /api/dashboard/sessions
  router.get('/dashboard/sessions', (_req, res) => {
    res.json({
      sessions: sessionManager ? sessionManager.listSessions() : [],
    });
  });

  // GET /api/dashboard/blocklist
  router.get('/dashboard/blocklist', (_req, res) => {
    const entries = pipeline && pipeline.blocklist && pipeline.blocklist.entries instanceof Map
      ? Array.from(pipeline.blocklist.entries.entries()).map(([ip, entry]) => ({ ip, ...entry }))
      : [];
    res.json({ blocklist: entries });
  });

  // DELETE /api/dashboard/blocklist/:ip
  router.delete('/dashboard/blocklist/:ip', (req, res) => {
    const ip = req.params.ip;
    if (!pipeline || !pipeline.blocklist) {
      return res.status(503).json({ error: 'Blocklist unavailable' });
    }
    const removed = pipeline.blocklist.removeIP(ip);
    if (!removed) {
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
