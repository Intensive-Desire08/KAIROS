'use strict';

const express = require('express');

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

  // POST /api/session/request
  router.post('/session/request', async (req, res) => {
    const requestId = eventBus ? eventBus.nextId('REQ') : null;
    const { sourceDevice, targetDevice, sourceIP, targetIP } = req.body || {};
    if (!sourceDevice || !targetDevice) {
      return res.status(400).json({ error: 'sourceDevice and targetDevice are required', requestId });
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

  // GET /api/devices
  router.get('/devices', (_req, res) => {
    const devices = deviceRegistry
      ? deviceRegistry.listDevices().map((d) => ({
          deviceId: d.deviceId,
          metadata: d.metadata,
          registeredAt: d.registeredAt,
          lastSeen: d.lastSeen,
          authenticated: sessionManager ? sessionManager.isAuthenticated(d.deviceId) : false,
        }))
      : [];
    res.json({ devices });
  });

  // GET /api/events — recent Gateway events (localhost diagnostic tooling)
  router.get('/events', (req, res) => {
    if (!eventBus) {
      return res.json({ events: [] });
    }
    const { category, deviceId, sessionId, messageId, limit } = req.query || {};
    res.json({
      events: eventBus.getRecent({ category, deviceId, sessionId, messageId, limit }),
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
