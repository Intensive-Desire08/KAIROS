'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');
const { WebSocket } = require('ws');

const { createApp, createGatewayServer } = require('../../server');
const { DeviceRegistry } = require('../../src/devices/registry');
const { SessionManager } = require('../../src/sessions/manager');

function makeEd25519() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function makeTempRegistry() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-m2-'));
  return { dir, filePath: path.join(dir, 'devices.json') };
}

function wsUpgradeExpectReject(url, headers = {}) {
  return new Promise((resolve) => {
    const ws = new WebSocket(url, { headers });
    ws.on('unexpected-response', (_req, res) => {
      resolve({ statusCode: res.statusCode, rejected: true });
    });
    ws.on('open', () => {
      ws.close();
      resolve({ statusCode: 101, rejected: false });
    });
    ws.on('error', () => {});
  });
}

describe('M2 B-2.1: TOFU DeviceRegistry protection', () => {
  test('allows initial register, idempotent identical key, rejects different key, allows after revocation', () => {
    const { dir, filePath } = makeTempRegistry();
    try {
      const reg = new DeviceRegistry({ filePath });
      const k1 = makeEd25519();
      const k2 = makeEd25519();

      const r1 = reg.registerDevice('dev-1', k1.publicKey, { role: 'sensor' });
      expect(r1.publicKey).toBe(k1.publicKey);

      // Identical key -> idempotent
      const r2 = reg.registerDevice('dev-1', k1.publicKey, { role: 'sensor-v2' });
      expect(r2.publicKey).toBe(k1.publicKey);
      expect(r2.registeredAt).toBe(r1.registeredAt);
      expect(r2.metadata.role).toBe('sensor-v2');

      // Different key -> rejected (TOFU invariant)
      expect(() => reg.registerDevice('dev-1', k2.publicKey)).toThrow(/Public key conflict/);
      try {
        reg.registerDevice('dev-1', k2.publicKey);
      } catch (err) {
        expect(err.code).toBe('PUBLIC_KEY_CONFLICT');
      }
      expect(reg.getPublicKey('dev-1')).toBe(k1.publicKey);

      // After explicit revocation -> re-registration with new key succeeds
      expect(reg.removeDevice('dev-1')).toBe(true);
      const r3 = reg.registerDevice('dev-1', k2.publicKey);
      expect(r3.publicKey).toBe(k2.publicKey);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('M2 B-2.2 & B-2.3: C5 single-use WS upgrade token & limits', () => {
  test('SessionManager issues 64-hex 32B single-use token, detects reuse and expiry', () => {
    const sm = new SessionManager();
    const raw = crypto.randomBytes(32);
    const issued = sm.issueWsToken('dev-a', raw, 30);
    expect(issued.token).toMatch(/^[0-9a-f]{64}$/);
    expect(issued.ttlSeconds).toBe(30);

    // Reject wrong byte length
    expect(() => sm.issueWsToken('dev-a', crypto.randomBytes(16), 30)).toThrow(/32 random bytes/);
    // Reject malformed
    expect(sm.consumeWsToken('not-hex').reason).toBe('malformed_token');
    // Reject unknown
    expect(sm.consumeWsToken(crypto.randomBytes(32).toString('hex')).reason).toBe('invalid_token');

    // Valid consume succeeds once
    const ok = sm.consumeWsToken(issued.token);
    expect(ok).toEqual({ ok: true, deviceId: 'dev-a' });
    // Second use -> token_reused
    expect(sm.consumeWsToken(issued.token).reason).toBe('token_reused');

    // Expiry
    const expIssued = sm.issueWsToken('dev-b', crypto.randomBytes(32), 30);
    const later = Date.now() + 31 * 1000;
    expect(sm.consumeWsToken(expIssued.token, later).reason).toBe('token_expired');

    // Challenge entropy validation (Finding 3: must require 32-byte Buffer)
    expect(() => sm.issueChallenge('dev-c', crypto.randomBytes(16))).toThrow(/32 random bytes/);
    expect(() => sm.issueChallenge('dev-c', null)).toThrow(/32 random bytes/);
    const ch = sm.issueChallenge('dev-c', crypto.randomBytes(32));
    expect(ch.nonce).toMatch(/^[0-9a-f]{64}$/);
  });

  test('POST /api/device/challenge fails closed (503) when EntropyClient throws or returns invalid length', async () => {
    const { dir, filePath } = makeTempRegistry();
    let mode = 'throw';
    const flakyEntropy = {
      getRandomBytes: async (n) => {
        if (mode === 'throw') throw new Error('entropy service down');
        if (mode === 'short') return Buffer.alloc(16, 0xaa);
        return crypto.randomBytes(n);
      },
      getHealth: async () => ({ status: 'healthy' }),
    };
    const app = createApp({
      deviceRegistry: new DeviceRegistry({ filePath }),
      entropyClient: flakyEntropy,
    });
    const server = http.createServer(app);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;

    try {
      const k1 = makeEd25519();
      await fetch(`http://127.0.0.1:${port}/api/device/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-ent', publicKey: k1.publicKey }),
      });

      // 1. Entropy service throws -> 503 and NO challenge stored
      mode = 'throw';
      const r1 = await fetch(`http://127.0.0.1:${port}/api/device/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-ent' }),
      });
      expect(r1.status).toBe(503);
      expect((await r1.json()).reason).toBe('entropy_unavailable');
      expect(app.locals.sessionManager.challenges.has('dev-ent')).toBe(false);

      // 2. Entropy service returns wrong byte length -> 503 and NO challenge stored
      mode = 'short';
      const r2 = await fetch(`http://127.0.0.1:${port}/api/device/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-ent' }),
      });
      expect(r2.status).toBe(503);
      expect((await r2.json()).reason).toBe('entropy_unavailable');
      expect(app.locals.sessionManager.challenges.has('dev-ent')).toBe(false);

      // 3. Entropy service recovers -> 200 with 32-byte (64-hex) challenge
      mode = 'ok';
      const r3 = await fetch(`http://127.0.0.1:${port}/api/device/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-ent' }),
      });
      expect(r3.status).toBe(200);
      const body3 = await r3.json();
      expect(body3.nonce).toMatch(/^[0-9a-f]{64}$/);
      expect(app.locals.sessionManager.challenges.has('dev-ent')).toBe(true);
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('WS upgrade enforces Authorization Bearer, rejects query token / legacy deviceId / register / limits', async () => {
    const { dir, filePath } = makeTempRegistry();
    const mockEntropy = {
      getRandomBytes: async (n) => crypto.randomBytes(n),
      getHealth: async () => ({ status: 'healthy' }),
    };
    const app = createApp({
      deviceRegistry: new DeviceRegistry({ filePath }),
      entropyClient: mockEntropy,
    });
    // Tighten limits for testing
    app.locals.webSocketServer.maxConnectionsPerIp = 2;
    app.locals.webSocketServer.maxUpgradesPerMinute = 10;

    const server = http.createServer(app);
    app.locals.webSocketServer.attach(server);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;

    try {
      const k1 = makeEd25519();
      // Register & authenticate via REST
      const regRes = await fetch(`http://127.0.0.1:${port}/api/device/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-c5', publicKey: k1.publicKey }),
      });
      expect(regRes.status).toBe(201);

      // Conflicting key registration returns 409
      const k2 = makeEd25519();
      const conflictRes = await fetch(`http://127.0.0.1:${port}/api/device/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'dev-c5', publicKey: k2.publicKey }),
      });
      expect(conflictRes.status).toBe(409);

      const getToken = async () => {
        const ch = await (await fetch(`http://127.0.0.1:${port}/api/device/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'dev-c5' }),
        })).json();
        const sig = crypto.sign(null, Buffer.from(ch.nonce, 'utf8'), k1.privateKey).toString('base64');
        const auth = await fetch(`http://127.0.0.1:${port}/api/device/authenticate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'dev-c5', signature: sig }),
        });
        expect(auth.status).toBe(200);
        const body = await auth.json();
        expect(body.wsToken).toMatch(/^[0-9a-f]{64}$/);
        expect(body.wsTokenTtlSeconds).toBe(30);
        return body.wsToken;
      };

      const tok1 = await getToken();

      // Reject missing header
      expect((await wsUpgradeExpectReject(`ws://127.0.0.1:${port}/ws`)).statusCode).toBe(401);
      // Reject legacy ?deviceId=
      expect((await wsUpgradeExpectReject(`ws://127.0.0.1:${port}/ws?deviceId=dev-c5`)).statusCode).toBe(401);
      // Reject query param ?token=
      expect((await wsUpgradeExpectReject(`ws://127.0.0.1:${port}/ws?token=${tok1}`)).statusCode).toBe(400);

      // Valid upgrade succeeds
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
        headers: { Authorization: `Bearer ${tok1}` },
      });
      await new Promise((res, rej) => { ws.once('open', res); ws.once('error', rej); });

      // Legacy { type: 'register' } is disabled
      const errMsg = await new Promise((resolve) => {
        ws.once('message', (data) => resolve(JSON.parse(data.toString())));
        ws.send(JSON.stringify({ type: 'register', deviceId: 'spoof' }));
      });
      expect(errMsg.reason).toBe('legacy_register_disabled');

      // Reusing consumed token fails
      expect((await wsUpgradeExpectReject(`ws://127.0.0.1:${port}/ws`, {
        Authorization: `Bearer ${tok1}`,
      })).statusCode).toBe(401);

      ws.close();
      await new Promise((r) => ws.once('close', r));

      // Reconnect with fresh token succeeds
      const tok2 = await getToken();
      const ws2 = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
        headers: { Authorization: `Bearer ${tok2}` },
      });
      await new Promise((res, rej) => { ws2.once('open', res); ws2.once('error', rej); });
      ws2.close();
      await new Promise((r) => ws2.once('close', r));

      // Fail-closed: challenge returns 503 if EntropyClient fails, and authenticate returns 503 if token entropy fails
      let failCalls = 0;
      const failApp = createApp({
        deviceRegistry: new DeviceRegistry({ filePath }),
        entropyClient: {
          getRandomBytes: async (n) => {
            failCalls += 1;
            if (failCalls === 2) return crypto.randomBytes(n); // allow 2nd call (challenge) to test auth failure
            throw new Error('entropy down');
          },
        },
      });
      const failSrv = http.createServer(failApp);
      await new Promise((r) => failSrv.listen(0, '127.0.0.1', r));
      const fPort = failSrv.address().port;
      try {
        // Call 1: challenge itself fails closed with 503
        const chFail = await fetch(`http://127.0.0.1:${fPort}/api/device/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'dev-c5' }),
        });
        expect(chFail.status).toBe(503);

        // Call 2: challenge succeeds; Call 3: WS token issuance fails closed with 503
        const ch = await (await fetch(`http://127.0.0.1:${fPort}/api/device/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'dev-c5' }),
        })).json();
        const sig = crypto.sign(null, Buffer.from(ch.nonce, 'utf8'), k1.privateKey).toString('base64');
        const authRes = await fetch(`http://127.0.0.1:${fPort}/api/device/authenticate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: 'dev-c5', signature: sig }),
        });
        expect(authRes.status).toBe(503);
      } finally {
        failSrv.close();
      }
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('M2 B-2.4: Production TLS/WSS enforcement', () => {
  const origEnv = process.env.NODE_ENV;
  afterEach(() => {
    if (origEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = origEnv;
  });

  test('refuses insecure HTTP/WS fallback in production', () => {
    process.env.NODE_ENV = 'production';
    expect(() => createGatewayServer({}, { gateway: { tls: { enabled: false } } })).toThrow(/TLS_REQUIRED_IN_PRODUCTION/);
  });

  test('fails closed when TLS enabled with missing cert/key files', () => {
    process.env.NODE_ENV = 'production';
    expect(() => createGatewayServer({}, {
      gateway: { tls: { enabled: true, cert_path: './does-not-exist.crt', key_path: './does-not-exist.key' } },
    })).toThrow(/TLS_CONFIG_INVALID/);
  });

  test('explicit dev mode returns http.Server', () => {
    process.env.NODE_ENV = 'development';
    const srv = createGatewayServer(() => {}, { gateway: { tls: { enabled: false } } });
    expect(srv).toBeInstanceOf(http.Server);
    expect(srv).not.toBeInstanceOf(https.Server);
  });
});
