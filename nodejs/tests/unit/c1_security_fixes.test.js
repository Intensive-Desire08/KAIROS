'use strict';

/**
 * Phase C / Milestone C1 — Security Remediation Regression Tests
 * Covers:
 * - C-01: Reserved identity protection, deviceId validation & Ed25519 SPKI validation
 * - C-03: AuditLedger deterministic recursive canonical SHA-256 hashing
 * - C-04: WS upgrade token invalidation on device revoke and nuke
 * - C-05: GET /api/sessions/:sessionId returns authoritative suite (no hardcoded HYBRID)
 */

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const { createApp } = require('../../server');
const { DeviceRegistry } = require('../../src/devices/registry');
const { SessionManager } = require('../../src/sessions/manager');
const { AuditLedger } = require('../../src/policy/auditLedger');
const { SUITE_CLASSIC_01 } = require('../../src/crypto/classicProtocol');

function makeEd25519() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function makeTempEnv() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-c1-'));
  const filePath = path.join(dir, 'devices.json');
  const app = createApp({
    deviceRegistry: new DeviceRegistry({ filePath }),
    entropyClient: {
      getRandomBytes: async (n) => crypto.randomBytes(n),
      getHealth: async () => ({ status: 'healthy' }),
    },
    logger: { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
  });
  const server = http.createServer(app);
  app.locals.webSocketServer.attach(server);
  return { dir, filePath, app, server };
}

describe('C-01: Reserved identity hijacking & registration input validation', () => {
  let env;
  let baseUrl;

  beforeEach(async () => {
    env = makeTempEnv();
    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    baseUrl = `http://127.0.0.1:${env.server.address().port}`;
  });

  afterEach(async () => {
    env.app.locals.webSocketServer.close();
    env.app.locals.sessionManager.stopCleanupTimer();
    await new Promise((r) => env.server.close(r));
    fs.rmSync(env.dir, { recursive: true, force: true });
  });

  test.each(['__monitor__', '__dashboard__', 'gateway', 'GATEWAY'])(
    'rejects registration of reserved identity %s (REST & DeviceRegistry)',
    async (reservedId) => {
      const k = makeEd25519();
      const res = await fetch(`${baseUrl}/api/device/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: reservedId, publicKey: k.publicKey }),
      });
      expect(res.status).toBe(403);
      expect((await res.json()).reason).toBe('reserved_device_id');
      expect(env.app.locals.deviceRegistry.hasDevice(reservedId)).toBe(false);

      expect(() => env.app.locals.deviceRegistry.registerDevice(reservedId, k.publicKey)).toThrow();
    }
  );

  test.each(['bad id', 'dev/1', 'dev$1', 'a'.repeat(65)])(
    'rejects invalid deviceId format/length: %s',
    async (badId) => {
      const k = makeEd25519();
      const res = await fetch(`${baseUrl}/api/device/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: badId, publicKey: k.publicKey }),
      });
      expect(res.status).toBe(400);
      expect((await res.json()).reason).toBe('invalid_device_id');
    }
  );

  test('rejects malformed or non-Ed25519 public key encoding', async () => {
    const x25519 = crypto.generateKeyPairSync('x25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const bad1 = await fetch(`${baseUrl}/api/device/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId: 'dev-bad-key', publicKey: 'not-a-valid-pem' }),
    });
    expect(bad1.status).toBe(400);
    expect((await bad1.json()).reason).toBe('invalid_public_key');

    const bad2 = await fetch(`${baseUrl}/api/device/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId: 'dev-wrong-alg', publicKey: x25519.publicKey }),
    });
    expect(bad2.status).toBe(400);
    expect((await bad2.json()).reason).toBe('invalid_public_key');
  });

  test('preserves valid TOFU enrollment and key-conflict rejection', async () => {
    const k1 = makeEd25519();
    const k2 = makeEd25519();

    const ok1 = await fetch(`${baseUrl}/api/device/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId: 'sensor-01.lab:A', publicKey: k1.publicKey }),
    });
    expect(ok1.status).toBe(201);

    const conflict = await fetch(`${baseUrl}/api/device/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId: 'sensor-01.lab:A', publicKey: k2.publicKey }),
    });
    expect(conflict.status).toBe(409);
    expect((await conflict.json()).reason).toBe('public_key_conflict');
  });
});

describe('C-03: AuditLedger deterministic recursive canonical hashing', () => {
  test('detects nested details tampering (including keyFp and rotationId)', () => {
    const ledger = new AuditLedger();
    ledger.append('rotate_key_committed', 'KRS-1', {
      keyFp: '0123456789abcdef',
      rotationId: 'ROT-1',
      nested: { a: 1, b: [10, 20] },
    });
    expect(ledger.verify()).toEqual({ valid: true, length: 1 });

    // Tamper details.keyFp
    ledger.entries[0].details.keyFp = 'ffffffffffffffff';
    expect(ledger.verify().valid).toBe(false);

    // Restore keyFp, tamper rotationId
    ledger.entries[0].details.keyFp = '0123456789abcdef';
    ledger.entries[0].details.rotationId = 'TAMPERED';
    expect(ledger.verify().valid).toBe(false);

    // Restore rotationId, tamper deep nested value
    ledger.entries[0].details.rotationId = 'ROT-1';
    ledger.entries[0].details.nested.a = 999;
    expect(ledger.verify().valid).toBe(false);

    // Restore nested.a, flip array element order
    ledger.entries[0].details.nested.a = 1;
    ledger.entries[0].details.nested.b = [20, 10];
    expect(ledger.verify().valid).toBe(false);

    // Restore original -> valid again
    ledger.entries[0].details.nested.b = [10, 20];
    expect(ledger.verify()).toEqual({ valid: true, length: 1 });
  });

  test('nested object key ordering does not change hash; different values do', () => {
    const l1 = new AuditLedger();
    const l2 = new AuditLedger();
    const l3 = new AuditLedger();
    const e1 = l1.append('evt', 'S1', { z: 1, a: { d: 4, c: 3 } });
    const e2 = l2.append('evt', 'S1', { a: { c: 3, d: 4 }, z: 1 });
    const e3 = l3.append('evt', 'S1', { a: { c: 3, d: 5 }, z: 1 });
    // Force identical timestamps to compare canonical hashes directly
    e2.timestamp = e1.timestamp;
    l2.entries[0].hash = e1.hash;
    expect(l2.verify()).toEqual({ valid: true, length: 1 });
    expect(e3.hash).not.toBe(e1.hash);
  });

  test('detects top-level tampering in multi-entry chain', () => {
    const ledger = new AuditLedger();
    ledger.append('first', 'S1', { ok: true });
    ledger.append('second', 'S1', { ok: true });
    expect(ledger.verify()).toEqual({ valid: true, length: 2 });

    ledger.entries[0].action = 'altered';
    expect(ledger.verify()).toMatchObject({ valid: false, failedAt: 0 });
  });
});

describe('C-04: WS upgrade token invalidation on revoke & nuke', () => {
  test('SessionManager.revokeWsTokensForDevice() invalidates only target device tokens', () => {
    const sm = new SessionManager();
    const tokA1 = sm.issueWsToken('dev-a', crypto.randomBytes(32), 30);
    const tokA2 = sm.issueWsToken('dev-a', crypto.randomBytes(32), 30);
    const tokB = sm.issueWsToken('dev-b', crypto.randomBytes(32), 30);

    expect(sm.revokeWsTokensForDevice('dev-a')).toBe(2);
    expect(sm.consumeWsToken(tokA1.token)).toEqual({ ok: false, reason: 'invalid_token' });
    expect(sm.consumeWsToken(tokA2.token)).toEqual({ ok: false, reason: 'invalid_token' });
    // Unrelated device token remains valid and single-use
    expect(sm.consumeWsToken(tokB.token)).toEqual({ ok: true, deviceId: 'dev-b' });
    expect(sm.consumeWsToken(tokB.token)).toEqual({ ok: false, reason: 'token_reused' });
  });

  test('REST revoke and nuke immediately invalidate outstanding WS upgrade tokens', async () => {
    const env = makeTempEnv();
    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    const baseUrl = `http://127.0.0.1:${env.server.address().port}`;
    try {
      const kA = makeEd25519();
      const kB = makeEd25519();
      await fetch(`${baseUrl}/api/device/register`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-a', publicKey: kA.publicKey }),
      });
      await fetch(`${baseUrl}/api/device/register`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-b', publicKey: kB.publicKey }),
      });

      const tokA = env.app.locals.sessionManager.issueWsToken('dev-a', crypto.randomBytes(32), 30);
      const tokB = env.app.locals.sessionManager.issueWsToken('dev-b', crypto.randomBytes(32), 30);

      // Revoke dev-a
      const revRes = await fetch(`${baseUrl}/api/devices/dev-a/revoke`, { method: 'POST' });
      expect(revRes.status).toBe(200);
      expect((await revRes.json()).wsTokensRevoked).toBe(1);
      expect(env.app.locals.sessionManager.consumeWsToken(tokA.token).ok).toBe(false);
      // dev-b remains valid until nuke
      expect(env.app.locals.sessionManager.wsTokens.has(tokB.token)).toBe(true);

      // Nuke clears remaining tokens
      const nukeRes = await fetch(`${baseUrl}/api/devices/nuke`, { method: 'POST' });
      expect(nukeRes.status).toBe(200);
      expect(env.app.locals.sessionManager.consumeWsToken(tokB.token).ok).toBe(false);
      expect(env.app.locals.sessionManager.wsTokens.size).toBe(0);
      expect(env.app.locals.sessionManager.usedWsTokens.size).toBe(0);
    } finally {
      env.app.locals.webSocketServer.close();
      env.app.locals.sessionManager.stopCleanupTimer();
      await new Promise((r) => env.server.close(r));
      fs.rmSync(env.dir, { recursive: true, force: true });
    }
  });
});

describe('C-05: GET /api/sessions/:sessionId returns authoritative suite', () => {
  test('reports KAIROS-CLASSIC-01 and never fabricates a suite when missing', async () => {
    const env = makeTempEnv();
    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    const baseUrl = `http://127.0.0.1:${env.server.address().port}`;
    try {
      const s1 = env.app.locals.sessionManager.createSession({
        sessionId: 'KRS-C05-01',
        sourceDevice: 'dev-a',
        targetDevice: 'dev-b',
      });
      expect(s1.suite).toBe(SUITE_CLASSIC_01);

      const r1 = await fetch(`${baseUrl}/api/sessions/KRS-C05-01`);
      expect(r1.status).toBe(200);
      const b1 = await r1.json();
      expect(b1.suite).toBe(SUITE_CLASSIC_01);

      // Missing metadata suite -> null (never fabricated)
      s1.suite = null;
      const r2 = await fetch(`${baseUrl}/api/sessions/KRS-C05-01`);
      expect(r2.status).toBe(200);
      expect((await r2.json()).suite).toBeNull();
    } finally {
      env.app.locals.webSocketServer.close();
      env.app.locals.sessionManager.stopCleanupTimer();
      await new Promise((r) => env.server.close(r));
      fs.rmSync(env.dir, { recursive: true, force: true });
    }
  });
});
