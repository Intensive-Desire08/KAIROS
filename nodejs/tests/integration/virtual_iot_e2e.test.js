'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const WebSocket = require('ws');

const { startServer } = require('../../server');
const { config } = require('../../src/config');
const { DeviceRegistry } = require('../../src/devices');
const { VirtualIoTSimulator } = require('../../../scripts/virtual_iot_sim');

const silentLogger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
};

describe('VirtualIoTSim <-> Gateway E2E integration', () => {
  let tmpDir;
  let app;
  let server;
  let port;
  let sim;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-iot-e2e-'));
    const devicesPath = path.join(tmpDir, 'gateway_devices.json');
    const simStorePath = path.join(tmpDir, 'virtual_devices.json');

    const started = startServer({
      config: {
        ...config,
        gateway: { ...config.gateway, host: '127.0.0.1', port: 0 },
        ml: { ...config.ml, url: 'http://127.0.0.1:59997', timeout_ms: 150, degradation_threshold: 3 },
      },
      deviceRegistry: new DeviceRegistry({ filePath: devicesPath }),
      entropyClient: {
        getRandomBytes: async (n) => crypto.randomBytes(n),
        getHealth: async () => ({ status: 'healthy' }),
      },
      logger: silentLogger,
    });
    app = started.app;
    server = started.server;
    await new Promise((r) => server.once('listening', r));
    port = server.address().port;

    sim = new VirtualIoTSimulator({
      host: '127.0.0.1',
      port,
      storePath: simStorePath,
    });
  });

  afterAll(async () => {
    if (sim) sim.disconnectAll();
    if (app) {
      app.locals.webSocketServer.close();
      app.locals.sessionManager.stopCleanupTimer();
    }
    if (server) await new Promise((r) => server.close(r));
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  test('full device lifecycle: register -> Ed25519 auth -> session -> WS message -> ack -> monitor', async () => {
    const d1 = sim.store.create('Temp Sensor', 'sensor', 'SENSOR_001');
    const d2 = sim.store.create('Humidity Sensor', 'sensor', 'SENSOR_002');
    expect(d1.deviceId).toBe('SENSOR_001');
    expect(d2.deviceId).toBe('SENSOR_002');

    // Register via REST
    const r1 = await sim.registerDevice('SENSOR_001');
    const r2 = await sim.registerDevice('SENSOR_002');
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);

    // Invalid signature must be rejected
    const badAuth = await sim.authenticateDevice('SENSOR_001', { tamperSignature: true });
    expect(badAuth.ok).toBe(false);
    expect(badAuth.data.reason).toBe('invalid_signature');

    // Real Ed25519 challenge-response must succeed
    const a1 = await sim.authenticateDevice('SENSOR_001');
    const a2 = await sim.authenticateDevice('SENSOR_002');
    expect(a1.ok).toBe(true);
    expect(a1.data.authenticated).toBe(true);
    expect(a2.ok).toBe(true);

    // Session establishment
    const sess = await sim.establishSession('SENSOR_001', 'SENSOR_002');
    expect(sess.ok).toBe(true);
    expect(sess.data.sessionId).toMatch(/^KRS-/);
    // Pre-M6 legacy VirtualIoTSim does not run the 4-message handshake yet; mark metadata ACTIVE for passthrough test
    const sObj = app.locals.sessionManager.getSession(sess.data.sessionId);
    sObj.handshakeState = 'ACTIVE';
    sObj.status = 'active';

    // Attach monitor WebSocket (using C5 single-use upgrade token)
    const monitorEvents = [];
    const monToken = app.locals.sessionManager.issueWsToken('__monitor__', crypto.randomBytes(32), 30);
    const monitorWs = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
      headers: { Authorization: `Bearer ${monToken.token}` },
    });
    await new Promise((r) => monitorWs.once('open', r));
    monitorWs.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.event) monitorEvents.push(m.event);
    });

    // Connect both virtual devices via WebSocket
    await sim.connectWebSocket('SENSOR_001');
    await sim.connectWebSocket('SENSOR_002');

    // Send arbitrary text message from SENSOR_001 to SENSOR_002
    const env = sim.sendMessage('SENSOR_001', 'SENSOR_002', 'Hello SENSOR_002, temp is 24C.');

    // Wait briefly for message delivery + ack + monitor stream
    await new Promise((r) => setTimeout(r, 300));

    // Destination received the exact message with matching message_id and session_id
    const inbox2 = sim.inbox.get('SENSOR_002') || [];
    expect(inbox2.length).toBe(1);
    expect(inbox2[0].message_id).toBe(env.message_id);
    expect(inbox2[0].session_id).toBe(env.session_id);
    expect(inbox2[0].payload).toBe('Hello SENSOR_002, temp is 24C.');

    // Monitor observed MESSAGE_RECEIVED, MESSAGE_FORWARDED, MESSAGE_ACK
    const eventNames = monitorEvents.filter((e) => e.messageId === env.message_id).map((e) => e.event);
    expect(eventNames).toContain('MESSAGE_RECEIVED');
    expect(eventNames).toContain('MESSAGE_FORWARDED');
    expect(eventNames).toContain('MESSAGE_ACK');

    // Disconnect isolation: SENSOR_002 disconnects without dropping SENSOR_001
    sim.disconnect('SENSOR_002');
    await new Promise((r) => setTimeout(r, 50));
    expect(sim.sockets.has('SENSOR_001')).toBe(true);
    expect(sim.sockets.has('SENSOR_002')).toBe(false);

    monitorWs.close();
  });

  test('rejects unauthenticated/unregistered session requests and syncs revocation', async () => {
    // Unregistered device (no REST bearer token) cannot establish session — rejected 401 before leaking existence
    const s1 = await sim.establishSession('GHOST_DEV', 'SENSOR_001');
    expect(s1.ok).toBe(false);
    expect(s1.status).toBe(401);
    expect(s1.data.reason).toBe('missing_authorization_bearer');

    // Registered but unauthenticated device cannot establish session
    sim.store.create('Unauth Sensor', 'sensor', 'UNAUTH_001');
    await sim.registerDevice('UNAUTH_001');
    const s2 = await sim.establishSession('UNAUTH_001', 'gateway');
    expect(s2.ok).toBe(false);
    expect(s2.status).toBe(401);
    expect(s2.data.reason).toBe('missing_authorization_bearer');

    // Revoking SENSOR_001 reflects immediately in syncDeviceStatus
    const rev = await fetch(`http://127.0.0.1:${port}/api/devices/SENSOR_001/revoke`, { method: 'POST' });
    expect(rev.ok).toBe(true);
    const synced = await sim.syncDeviceStatus('SENSOR_001');
    expect(synced.gatewayOnline).toBe(true);
    expect(synced.registered).toBe(false);
    expect(synced.authenticated).toBe(false);
    expect(synced.activeSessions.length).toBe(0);
  });

  test('blocklist DELETE returns 404 for unknown IP and prepareForMessage handles peer-to-peer', async () => {
    const del = await fetch(`http://127.0.0.1:${port}/api/dashboard/blocklist/10.99.99.99`, { method: 'DELETE' });
    expect(del.status).toBe(404);

    // Setup two fresh devices for prepareForMessage regression test
    sim.store.create('Peer A', 'sensor', 'PEER_A');
    sim.store.create('Peer B', 'sensor', 'PEER_B');
    await sim.registerDevice('PEER_A');
    await sim.registerDevice('PEER_B');
    await sim.authenticateDevice('PEER_A');
    await sim.authenticateDevice('PEER_B');
    await sim.establishSession('PEER_A', 'PEER_B');
    await sim.connectWebSocket('PEER_B');

    const prep = await sim.prepareForMessage('PEER_A', 'PEER_B');
    expect(prep.ok).toBe(true);
    expect(prep.sessionId).toMatch(/^KRS-/);

    // Duplicate connection with a fresh C5 token for already-connected PEER_B must be rejected with 4009
    const dupToken = app.locals.sessionManager.issueWsToken('PEER_B', crypto.randomBytes(32), 30);
    const dupWs = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
      headers: { Authorization: `Bearer ${dupToken.token}` },
    });
    const closeInfo = await new Promise((resolve) => {
      dupWs.on('close', (code, reason) => resolve({ code, reason: reason.toString() }));
    });
    expect(closeInfo.code).toBe(4009);
    expect(closeInfo.reason).toBe('device_already_connected');
  });
});
