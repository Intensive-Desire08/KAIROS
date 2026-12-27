'use strict';

const crypto = require('crypto');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { createApp } = require('../../server');
const { GatewayPipeline } = require('../../src/gateway/pipeline');
const { MLClient } = require('../../src/ml/client');
const { EntropyClient } = require('../../src/crypto/entropyClient');
const { CryptoEngine } = require('../../src/crypto/cryptoEngine');
const { ActionExecutor } = require('../../src/policy/actions');
const { RateLimiter } = require('../../src/policy/rateLimiter');
const { Blocklist } = require('../../src/policy/blocklist');
const { SessionManager } = require('../../src/sessions/manager');
const { DeviceRegistry } = require('../../src/devices/registry');

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, url: `http://127.0.0.1:${server.address().port}` });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(resolve));
}

describe('Integration fixes regression tests (D1, D5, D6, D7, D9)', () => {
  test('D1: GatewayPipeline enforces RateLimiter.checkLimit().allowed', async () => {
    const blPath = path.join(os.tmpdir(), `kairos_reg_d1_${Date.now()}.json`);
    const rl = new RateLimiter();
    rl.setLimit('dev_d1', 1);
    const benignMl = {
      analyze: async () => ({
        threat_score: 0.05,
        level: 'green',
        confidence: 0.9,
        attack_label: null,
        fallback: false,
      }),
    };
    const pipe = new GatewayPipeline({
      mlClient: benignMl,
      rateLimiter: rl,
      blocklist: new Blocklist(blPath),
    });

    try {
      const r1 = await pipe.processTraffic({ sessionId: 'S-D1', source: 'dev_d1', target: 'd2', byteLength: 50 });
      const r2 = await pipe.processTraffic({ sessionId: 'S-D1', source: 'dev_d1', target: 'd2', byteLength: 50 });
      const r3 = await pipe.processTraffic({ sessionId: 'S-D1', source: 'dev_d1', target: 'd2', byteLength: 50 });

      expect(r1.allowed).toBe(true);
      expect(r2.allowed).toBe(false);
      expect(r2.reason).toBe('rate_limit');
      expect(r3.allowed).toBe(false);
      expect(r3.reason).toBe('rate_limit');
    } finally {
      if (fs.existsSync(blPath)) fs.unlinkSync(blPath);
    }
  });

  test('D5: MLClient.analyze rejects missing/invalid confidence and invalid attack_label', async () => {
    const invalidPayloads = [
      { threat_score: 0.6, level: 'orange', attack_label: 'DOS' }, // missing confidence
      { threat_score: 0.6, level: 'orange', confidence: -0.1, attack_label: 'DOS' }, // negative confidence
      { threat_score: 0.6, level: 'orange', confidence: 1.5, attack_label: 'DOS' }, // > 1 confidence
      { threat_score: 0.6, level: 'orange', confidence: 'high', attack_label: 'DOS' }, // wrong type
      { threat_score: 0.6, level: 'orange', confidence: 0.8, attack_label: 'UNKNOWN_CLASS' }, // unexpected label
      { threat_score: 0.6, level: 'orange', confidence: 0.8, attack_label: 123 }, // wrong label type
    ];

    for (const payload of invalidPayloads) {
      const mock = await startMockServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      });
      try {
        const client = new MLClient({ url: mock.url, timeoutMs: 500 });
        const result = await client.analyze({ session_id: 'S-D5' });
        expect(result.fallback).toBe(true);
      } finally {
        await closeServer(mock.server);
      }
    }

    // Valid payloads (null label and allowed attack labels) must still succeed
    for (const label of [null, 'DOS', 'BRUTE_FORCE', 'PORT_SCAN']) {
      const mock = await startMockServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          threat_score: 0.6,
          level: 'orange',
          confidence: 0.8,
          attack_label: label,
        }));
      });
      try {
        const client = new MLClient({ url: mock.url, timeoutMs: 500 });
        const result = await client.analyze({ session_id: 'S-D5-OK' });
        expect(result.fallback).toBe(false);
        expect(result.attack_label).toBe(label);
      } finally {
        await closeServer(mock.server);
      }
    }
  });

  test('D6: Gateway /status actively probes ML health (reachable and unreachable)', async () => {
    const mlMock = await startMockServer((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'healthy', detection_mode: 'if_xgb_rules', model_loaded: true }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const entMock = await startMockServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'healthy' }));
    });
    const regPath = path.join(os.tmpdir(), `kairos_reg_d6_${Date.now()}.json`);
    const appUp = createApp({
      deviceRegistry: new DeviceRegistry({ filePath: regPath }),
      mlClient: new MLClient({ url: mlMock.url, timeoutMs: 500 }),
      entropyClient: new EntropyClient({ url: entMock.url, timeoutMs: 500 }),
    });
    const appDown = createApp({
      deviceRegistry: new DeviceRegistry({ filePath: regPath }),
      mlClient: new MLClient({ url: 'http://127.0.0.1:19997', timeoutMs: 300 }),
      entropyClient: new EntropyClient({ url: entMock.url, timeoutMs: 500 }),
    });

    const srvUp = http.createServer(appUp);
    const srvDown = http.createServer(appDown);
    await new Promise((r) => srvUp.listen(0, '127.0.0.1', r));
    await new Promise((r) => srvDown.listen(0, '127.0.0.1', r));

    try {
      const resUp = await fetch(`http://127.0.0.1:${srvUp.address().port}/status`).then((r) => r.json());
      expect(resUp.dependencies.ml.reachable).toBe(true);
      expect(resUp.dependencies.ml.health.detection_mode).toBe('if_xgb_rules');

      const resDown = await fetch(`http://127.0.0.1:${srvDown.address().port}/status`).then((r) => r.json());
      expect(resDown.dependencies.ml.reachable).toBe(false);
      expect(typeof resDown.dependencies.ml.healthError).toBe('string');
      expect(resDown.dependencies.ml.healthError.length).toBeGreaterThan(0);
    } finally {
      await closeServer(srvUp);
      await closeServer(srvDown);
      await closeServer(mlMock.server);
      await closeServer(entMock.server);
      if (fs.existsSync(regPath)) fs.unlinkSync(regPath);
    }
  });

  test('D7: rotateSessionKey generates distinct nonces for source and target envelopes', async () => {
    const sm = new SessionManager();
    const srcKeys = crypto.generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
    const dstKeys = crypto.generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
    sm.createSession({
      sessionId: 'S-D7',
      sourceDevice: 'src',
      targetDevice: 'dst',
      sourcePublicKey: srcKeys.publicKey,
      targetPublicKey: dstKeys.publicKey,
      sessionKey: crypto.randomBytes(32),
    });

    const delivered = [];
    let exec;
    exec = new ActionExecutor({
      sessionManager: sm,
      cryptoEngine: new CryptoEngine(),
      entropyPool: { getRandomBytes: async (n) => crypto.randomBytes(n) },
      rotationAckTimeoutMs: 50,
      rotationMaxRetries: 0,
      rotationRetryDelayMs: 0,
      webSocketServer: {
        notifyDevice: async (id, msg) => {
          delivered.push({ id, msg });
          if (msg.type === 'key_rotate_prepare') {
            exec.handlePrepareAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok' });
          } else if (msg.type === 'key_rotate_commit') {
            exec.handleCommitAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok' });
          }
          return true;
        },
      },
    });

    const res = await exec.rotateSessionKey('S-D7');
    expect(res.success).toBe(true);
    const srcEnv = res.encryptedKeys.source;
    const dstEnv = res.encryptedKeys.target;
    expect(typeof srcEnv.nonce).toBe('string');
    expect(typeof dstEnv.nonce).toBe('string');
    expect(srcEnv.nonce).not.toBe(dstEnv.nonce);

    const auditEntry = exec.auditLedger.getEntries().at(-1);
    expect(auditEntry.details.sourceNonce).toBe(srcEnv.nonce);
    expect(auditEntry.details.targetNonce).toBe(dstEnv.nonce);
  });

  test('D9: EntropyClient validates base64 encoding and exact byte length, preserving old key on failure', async () => {
    const cases = [
      { name: 'short_16_bytes', body: { status: 'ok', bytes: 32, base64: crypto.randomBytes(16).toString('base64') } },
      { name: 'long_64_bytes', body: { status: 'ok', bytes: 32, base64: crypto.randomBytes(64).toString('base64') } },
      { name: 'invalid_base64', body: { status: 'ok', bytes: 32, base64: '!!!not_base64!!!' } },
      { name: 'unpadded_invalid_len', body: { status: 'ok', bytes: 32, base64: 'abc' } },
      { name: 'missing_payload', body: { status: 'ok', bytes: 32 } },
    ];

    for (const tc of cases) {
      const mock = await startMockServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(tc.body));
      });
      try {
        const ent = new EntropyClient({ url: mock.url, timeoutMs: 500, allowFallback: false });
        await expect(ent.getRandomBytes(32)).rejects.toThrow();

        const sm = new SessionManager();
        const origKey = crypto.randomBytes(32);
        sm.createSession({ sessionId: 'S-D9', sourceDevice: 'a', targetDevice: 'b', sessionKey: origKey });
        const exec = new ActionExecutor({
          sessionManager: sm,
          cryptoEngine: new CryptoEngine({ entropyClient: ent }),
          entropyPool: ent,
        });
        const out = await exec.rotateSessionKey('S-D9');
        expect(out.success).toBe(false);
        expect(sm.getSession('S-D9').sessionKey.equals(origKey)).toBe(true);
        expect(sm.getSession('S-D9').rotationCount).toBe(0);
      } finally {
        await closeServer(mock.server);
      }
    }

    // Valid exact 32-byte base64 response succeeds
    const expected = crypto.randomBytes(32);
    const okMock = await startMockServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', bytes: 32, base64: expected.toString('base64') }));
    });
    try {
      const ent = new EntropyClient({ url: okMock.url, timeoutMs: 500, allowFallback: false });
      const buf = await ent.getRandomBytes(32);
      expect(buf.equals(expected)).toBe(true);
      expect(buf.length).toBe(32);
    } finally {
      await closeServer(okMock.server);
    }
  });
});
