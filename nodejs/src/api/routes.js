'use strict';

const express = require('express');

function createApiRouter(deps = {}) {
  const {
    deviceRegistry,
    sessionManager,
    entropyClient,
    pipeline,
    webSocketServer,
    logger,
  } = deps;

  const router = express.Router();

  // POST /api/device/register
  router.post('/device/register', (req, res) => {
    const { deviceId, publicKey, metadata } = req.body || {};
    if (!deviceId || !publicKey) {
      return res.status(400).json({ error: 'deviceId and publicKey are required' });
    }
    const record = deviceRegistry.registerDevice(deviceId, publicKey, metadata || {});
    if (logger) {
      logger.info('Device registered', { deviceId });
    }
    return res.status(201).json({ status: 'registered', device: record });
  });

  // POST /api/session/request
  router.post('/session/request', async (req, res) => {
    const { sourceDevice, targetDevice, sourceIP, targetIP } = req.body || {};
    if (!sourceDevice || !targetDevice) {
      return res.status(400).json({ error: 'sourceDevice and targetDevice are required' });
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

    return res.status(201).json({
      sessionId: session.sessionId,
      expiresAt: new Date(session.expiresAt).toISOString(),
      lifetimeSeconds: session.lifetimeSeconds,
      challenge,
    });
  });

  // GET /api/dashboard/summary
  router.get('/dashboard/summary', (_req, res) => {
    const blocklistEntries = pipeline && pipeline.blocklist && typeof pipeline.blocklist.list === 'function'
      ? pipeline.blocklist.list()
      : [];

    res.json({
      devices: deviceRegistry ? deviceRegistry.listDevices().length : 0,
      activeSessions: sessionManager ? sessionManager.getActiveCount() : 0,
      blockedIPs: Array.isArray(blocklistEntries) ? blocklistEntries.length : 0,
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
    const entries = pipeline && pipeline.blocklist
      ? (pipeline.blocklist.entries instanceof Map
          ? Array.from(pipeline.blocklist.entries.entries()).map(([ip, entry]) => ({ ip, ...entry }))
          : [])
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
    return res.json({ status: 'unblocked', ip });
  });

  return router;
}

module.exports = {
  createApiRouter,
};
