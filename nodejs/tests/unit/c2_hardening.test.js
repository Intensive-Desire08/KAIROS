'use strict';

/**
 * Phase C / Milestone C2 — REST/WS Authorization, Abuse Protection & Resource Hardening
 * Covers:
 * - C-02: POST /api/session/request bearer auth & impersonation rejection,
 *         requireLocalAdmin() on diagnostic/dashboard/blocklist routes,
 *         bounded challenge/register rate limits
 * - C-06: Bounded in-memory collections, per-socket WS message rate limiting,
 *         tightened maxPayload (128 KiB)
 * - C-07: Outer E2E ciphertext envelope validation & message_ack participant check
 * - C-08: Recursive, cycle-safe, case-insensitive log redaction
 * - C-09: ActionExecutor fail-closed entropyPool & handleSessionSync committedEpoch
 */

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { WebSocket } = require('ws');

const { createApp } = require('../../server');
const { DeviceRegistry } = require('../../src/devices/registry');
const { SessionManager } = require('../../src/sessions/manager');
const { AuditLedger } = require('../../src/policy/auditLedger');
const { ActionExecutor } = require('../../src/policy/actions');
const { sanitizeMeta } = require('../../src/logger');

function makeEd25519() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function makeEnv(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-c2-'));
  const filePath = path.join(dir, 'devices.json');
  const app = createApp({
    deviceRegistry: new DeviceRegistry({ filePath }),
    entropyClient: {
      getRandomBytes: async (n) => crypto.randomBytes(n),
      getHealth: async () => ({ status: 'healthy' }),
    },
    logger: { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
    ...overrides,
  });
  const server = http.createServer(app);
  app.locals.webSocketServer.attach(server);
  return { dir, app, server };
}

describe('C-02: REST session auth, requireLocalAdmin & rate limiting', () => {
  test('POST /api/session/request rejects unauthenticated and impersonation attempts', async () => {
    const env = makeEnv();
    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${env.server.address().port}`;
    try {
      const kA = makeEd25519();
      const kB = makeEd25519();
      env.app.locals.deviceRegistry.registerDevice('DEV-A', kA.publicKey);
      env.app.locals.deviceRegistry.registerDevice('DEV-B', kB.publicKey);
      env.app.locals.sessionManager.authenticatedDevices.set('DEV-A', { authenticatedAt: new Date().toISOString() });
      env.app.locals.sessionManager.authenticatedDevices.set('DEV-B', { authenticatedAt: new Date().toISOString() });
      const tokA = env.app.locals.sessionManager.issueRestToken('DEV-A', crypto.randomBytes(32)).token;

      // Missing bearer -> 401
      const noAuth = await fetch(`${base}/api/session/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sourceDevice: 'DEV-A', targetDevice: 'DEV-B' }),
      });
      expect(noAuth.status).toBe(401);

      // DEV-A token attempting to impersonate DEV-B -> 403
      const imp = await fetch(`${base}/api/session/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({ sourceDevice: 'DEV-B', targetDevice: 'DEV-A' }),
      });
      expect(imp.status).toBe(403);
      expect((await imp.json()).reason).toBe('source_device_mismatch');

      // Matching DEV-A token -> 201
      const ok = await fetch(`${base}/api/session/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({ sourceDevice: 'DEV-A', targetDevice: 'DEV-B' }),
      });
      expect(ok.status).toBe(201);
    } finally {
      env.app.locals.webSocketServer.close();
      env.app.locals.sessionManager.stopCleanupTimer();
      await new Promise((r) => env.server.close(r));
      fs.rmSync(env.dir, { recursive: true, force: true });
    }
  });

  test('diagnostic/admin routes enforce loopback-only access and ignore X-Forwarded-For', async () => {
    const env = makeEnv();
    const router = env.app._router.stack.find((l) => l.name === 'router').handle;
    const protectedPaths = [
      { method: 'get', path: '/devices' },
      { method: 'get', path: '/devices/:deviceId' },
      { method: 'get', path: '/devices/:deviceId/sessions' },
      { method: 'get', path: '/sessions' },
      { method: 'get', path: '/sessions/:sessionId' },
      { method: 'get', path: '/events' },
      { method: 'get', path: '/dashboard/summary' },
      { method: 'get', path: '/dashboard/sessions' },
      { method: 'get', path: '/dashboard/blocklist' },
      { method: 'delete', path: '/dashboard/blocklist/:ip' },
    ];
    for (const spec of protectedPaths) {
      const layer = router.stack.find(
        (s) => s.route && s.route.path === spec.path && s.route.methods[spec.method]
      );
      expect(layer).toBeDefined();
      expect(layer.route.stack.length).toBeGreaterThanOrEqual(2);
      const mw = layer.route.stack[0].handle;
      let status = null;
      const mockRes = { status: (c) => { status = c; return { json: () => {} }; } };
      let nextCalled = false;
      // Remote IP spoofing X-Forwarded-For: 127.0.0.1 MUST still be rejected with 403
      mw(
        {
          socket: { remoteAddress: '203.0.113.10' },
          ip: '203.0.113.10',
          headers: { 'x-forwarded-for': '127.0.0.1' },
          originalUrl: `/api${spec.path}`,
        },
        mockRes,
        () => { nextCalled = true; }
      );
      expect(nextCalled).toBe(false);
      expect(status).toBe(403);
    }
    env.app.locals.webSocketServer.close();
    env.app.locals.sessionManager.stopCleanupTimer();
    fs.rmSync(env.dir, { recursive: true, force: true });
  });

  test('POST /api/device/challenge enforces per-device rate limit without affecting unrelated devices', async () => {
    const env = makeEnv();
    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${env.server.address().port}`;
    try {
      const kA = makeEd25519();
      const kB = makeEd25519();
      env.app.locals.deviceRegistry.registerDevice('RL-A', kA.publicKey);
      env.app.locals.deviceRegistry.registerDevice('RL-B', kB.publicKey);

      let got429 = false;
      for (let i = 0; i < 25; i += 1) {
        const r = await fetch(`${base}/api/device/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'RL-A' }),
        });
        if (r.status === 429) {
          got429 = true;
          break;
        }
      }
      expect(got429).toBe(true);

      // Unrelated device RL-B is NOT throttled by RL-A's per-device limit
      const okB = await fetch(`${base}/api/device/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'RL-B' }),
      });
      expect(okB.status).toBe(200);
    } finally {
      env.app.locals.webSocketServer.close();
      env.app.locals.sessionManager.stopCleanupTimer();
      await new Promise((r) => env.server.close(r));
      fs.rmSync(env.dir, { recursive: true, force: true });
    }
  });
});

describe('C-06: Resource bounds, WS message rate limit & maxPayload', () => {
  test('SessionManager enforces maxSessions & maxTombstones without evicting live state', () => {
    const sm = new SessionManager({ maxSessions: 2, maxTombstones: 2 });
    sm.createSession({ sessionId: 'S1', sourceDevice: 'A', targetDevice: 'B' });
    sm.createSession({ sessionId: 'S2', sourceDevice: 'C', targetDevice: 'D' });
    expect(() => sm.createSession({ sessionId: 'S3', sourceDevice: 'E', targetDevice: 'F' }))
      .toThrow(/capacity exceeded/);
    expect(sm.getSession('S1')).not.toBeNull();

    // Unrelated tombstone rejected while S1 & S2 reserve both tombstone slots (C2-R1 invariant)
    expect(() => sm.tombstoneSession('T1')).toThrow(/Tombstone capacity exceeded/);

    // Terminating S1 & S2 succeeds using their reserved slots
    expect(sm.terminateSession('S1')).toBe(true);
    expect(sm.terminateSession('S2')).toBe(true);
    expect(sm.isTombstoned('S1')).toBe(true);
    expect(sm.isTombstoned('S2')).toBe(true);
    expect(() => sm.tombstoneSession('T3')).toThrow(/Tombstone capacity exceeded/);
  });

  test('AuditLedger bounds in-memory entries while keeping retained chain valid', () => {
    const ledger = new AuditLedger(null, { maxEntries: 3 });
    for (let i = 0; i < 6; i += 1) {
      ledger.append('evt', `S${i}`, { idx: i });
    }
    expect(ledger.entries.length).toBe(3);
    expect(ledger.evictedCount).toBe(3);
    expect(ledger.verify()).toEqual({ valid: true, length: 3 });
  });

  test('GatewayWebSocketServer enforces 128 KiB default maxPayload and per-socket message rate limit', async () => {
    const env = makeEnv();
    env.app.locals.webSocketServer.maxMessagesPerSecond = 3;
    env.app.locals.webSocketServer.maxRateViolations = 2;
    expect(env.app.locals.webSocketServer.maxPayload).toBe(131072);

    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    const port = env.server.address().port;
    try {
      const tokA = env.app.locals.sessionManager.issueWsToken('SPA', crypto.randomBytes(32), 30).token;
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
        headers: { Authorization: `Bearer ${tokA}` },
      });
      await new Promise((res, rej) => { ws.once('open', res); ws.once('error', rej); });

      const errors = [];
      ws.on('message', (d) => errors.push(JSON.parse(d.toString('utf8'))));
      const closePromise = new Promise((r) => ws.once('close', (code) => r(code)));

      for (let i = 0; i < 6; i += 1) {
        ws.send('not-json');
      }
      const closeCode = await closePromise;
      expect(closeCode).toBe(4029);
      expect(errors.some((e) => e.reason === 'message_rate_limited')).toBe(true);
    } finally {
      env.app.locals.webSocketServer.close();
      env.app.locals.sessionManager.stopCleanupTimer();
      await new Promise((r) => env.server.close(r));
      fs.rmSync(env.dir, { recursive: true, force: true });
    }
  });
});

describe('C-07: Outer envelope & message_ack validation', () => {
  test('rejects malformed ciphertext envelope and forged message_ack targeting unrelated device', async () => {
    const env = makeEnv();
    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    const port = env.server.address().port;
    try {
      const kA = makeEd25519();
      const kB = makeEd25519();
      const kC = makeEd25519();
      env.app.locals.deviceRegistry.registerDevice('A', kA.publicKey);
      env.app.locals.deviceRegistry.registerDevice('B', kB.publicKey);
      env.app.locals.deviceRegistry.registerDevice('C', kC.publicKey);
      env.app.locals.sessionManager.authenticatedDevices.set('A', { authenticatedAt: new Date().toISOString() });
      env.app.locals.sessionManager.authenticatedDevices.set('B', { authenticatedAt: new Date().toISOString() });
      env.app.locals.sessionManager.authenticatedDevices.set('C', { authenticatedAt: new Date().toISOString() });
      env.app.locals.sessionManager.createSession({
        sessionId: 'KRS-C07',
        sourceDevice: 'A',
        targetDevice: 'B',
        status: 'active',
        handshakeState: 'ACTIVE',
      });

      const tokA = env.app.locals.sessionManager.issueWsToken('A', crypto.randomBytes(32), 30).token;
      const wsA = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { Authorization: `Bearer ${tokA}` } });
      await new Promise((res, rej) => { wsA.once('open', res); wsA.once('error', rej); });

      const msgs = [];
      wsA.on('message', (d) => msgs.push(JSON.parse(d.toString('utf8'))));

      // 1. Malformed nonce length (4 bytes instead of 12)
      wsA.send(JSON.stringify({
        type: 'device_message',
        session_id: 'KRS-C07',
        target: 'B',
        nonce: crypto.randomBytes(4).toString('base64'),
        tag: crypto.randomBytes(16).toString('base64'),
        ciphertext: Buffer.from('hello').toString('base64'),
      }));

      // 2. Forged message_ack targeting unrelated device C
      wsA.send(JSON.stringify({
        type: 'message_ack',
        message_id: 'MSG-FORGED',
        session_id: 'KRS-C07',
        source_device: 'C',
      }));

      await new Promise((r) => setTimeout(r, 80));
      expect(msgs.some((m) => m.reason === 'malformed_envelope')).toBe(true);
      expect(msgs.some((m) => m.reason === 'unauthorized_ack')).toBe(true);
      wsA.close();
    } finally {
      env.app.locals.webSocketServer.close();
      env.app.locals.sessionManager.stopCleanupTimer();
      await new Promise((r) => env.server.close(r));
      fs.rmSync(env.dir, { recursive: true, force: true });
    }
  });
});

describe('C-08: Recursive, cycle-safe, case-insensitive log redaction', () => {
  test('redacts nested secrets, arrays, mixed casing, handles cycles, and does not mutate input', () => {
    const raw = {
      sessionId: 'KRS-1',
      key: 'diagnostic-key-label',
      WS_Check: { wsToken: 'secret-ws', Authorization: 'Bearer xyz' },
      arr: [{ sharedSecret: 'abc', kI2R: 'def', safe: 42 }],
    };
    raw.self = raw;

    const clean = sanitizeMeta(raw);
    expect(clean.sessionId).toBe('KRS-1');
    expect(clean.key).toBe('diagnostic-key-label');
    expect(clean.WS_Check.wsToken).toBe('[REDACTED]');
    expect(clean.WS_Check.Authorization).toBe('[REDACTED]');
    expect(clean.arr[0].sharedSecret).toBe('[REDACTED]');
    expect(clean.arr[0].kI2R).toBe('[REDACTED]');
    expect(clean.arr[0].safe).toBe(42);
    expect(clean.self).toBe('[Circular]');
    // Original object untouched
    expect(raw.WS_Check.wsToken).toBe('secret-ws');
  });
});

describe('C-09: ActionExecutor fail-closed entropyPool & committedEpoch sync', () => {
  test('fails closed with ENTROPY_UNAVAILABLE when entropyPool is missing or returns invalid length', async () => {
    const sm = new SessionManager();
    sm.createSession({ sessionId: 'KRS-C09', sourceDevice: 'A', targetDevice: 'B' });
    const execNoEnt = new ActionExecutor({
      sessionManager: sm,
      entropyPool: null,
      webSocketServer: { notifyDevice: async () => true },
    });
    const r1 = await execNoEnt.rotateSessionKey('KRS-C09');
    expect(r1.success).toBe(false);
    expect(r1.error_code).toBe('ENTROPY_UNAVAILABLE');
    expect(sm.getSession('KRS-C09').status).toBe('active');

    const execBadEnt = new ActionExecutor({
      sessionManager: sm,
      entropyPool: { getRandomBytes: async () => Buffer.alloc(3) },
      webSocketServer: { notifyDevice: async () => true },
    });
    const r2 = await execBadEnt.rotateSessionKey('KRS-C09');
    expect(r2.success).toBe(false);
    expect(r2.error_code).toBe('ENTROPY_UNAVAILABLE');
  });

  test('handleSessionSync prefers committedEpoch over keyEpoch', async () => {
    const sm = new SessionManager();
    const s = sm.createSession({ sessionId: 'KRS-SYNC', sourceDevice: 'A', targetDevice: 'B' });
    s.committedEpoch = 5;
    s.keyEpoch = 3;
    const sent = [];
    const exec = new ActionExecutor({
      sessionManager: sm,
      entropyPool: { getRandomBytes: async (n) => crypto.randomBytes(n) },
      webSocketServer: { notifyDevice: async (id, msg) => { sent.push({ id, msg }); return true; } },
    });
    const res = await exec.handleSessionSync('KRS-SYNC', 'A');
    expect(res.ok).toBe(true);
    expect(res.sync.committed_epoch).toBe(5);
  });
});
