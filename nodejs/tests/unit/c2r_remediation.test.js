'use strict';

/**
 * Phase C / C2-R Targeted Remediation Regression Tests
 * Covers:
 * - C2-R1: Tombstone reservation invariant (active + live tombstones <= maxTombstones)
 * - C2-R2: Challenge limiter (IP, deviceId) isolation after hasDevice() & multi-pending lifecycle
 * - C2-R3: Strict canonical base64 & mandatory envelope metadata validation
 * - C2-R4: Logger normalization (snake_case/camelCase/UPPER), Buffer, Error, no toJSON() bypass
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
const { ActionExecutor } = require('../../src/policy/actions');
const { sanitizeMeta } = require('../../src/logger');

function makeEd25519() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function makeEnv(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-c2r-'));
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

describe('C2-R1: Tombstone reservation invariant', () => {
  test('guarantees every admitted session can be terminated & tombstoned even at maxTombstones', () => {
    const sm = new SessionManager({ maxSessions: 5, maxTombstones: 2 });
    sm.createSession({ sessionId: 'S1', sourceDevice: 'A', targetDevice: 'B' });
    sm.createSession({ sessionId: 'S2', sourceDevice: 'C', targetDevice: 'D' });

    // Third session must be rejected because 2 active sessions reserve all 2 tombstone slots
    expect(() => sm.createSession({ sessionId: 'S3', sourceDevice: 'E', targetDevice: 'F' }))
      .toThrow(/Tombstone reservation capacity exceeded/);

    // Terminating S1 succeeds using its reserved slot
    expect(sm.terminateSession('S1')).toBe(true);
    expect(sm.getSession('S1')).toBeNull();
    expect(sm.isTombstoned('S1')).toBe(true);

    // Terminating S2 also succeeds (1 live tombstone + 1 reserved slot = 2)
    expect(sm.terminateSession('S2')).toBe(true);
    expect(sm.getSession('S2')).toBeNull();
    expect(sm.isTombstoned('S2')).toBe(true);

    // Repeated termination is idempotent and cannot revive
    expect(sm.terminateSession('S1')).toBe(false);
    expect(() => sm.createSession({ sessionId: 'S1', sourceDevice: 'A', targetDevice: 'B' }))
      .toThrow(/permanently terminated/);
  });

  test('D10 COMMIT_INCOMPLETE terminates cleanly at full reserved tombstone capacity', async () => {
    const sm = new SessionManager({ maxSessions: 2, maxTombstones: 1 });
    sm.createSession({ sessionId: 'KRS-ROT-FULL', sourceDevice: 'A', targetDevice: 'B' });

    const sent = [];
    const exec = new ActionExecutor({
      sessionManager: sm,
      entropyPool: { getRandomBytes: async (n) => crypto.randomBytes(n) },
      webSocketServer: {
        notifyDevice: async (id, msg) => {
          sent.push({ id, msg });
          if (msg.type === 'key_rotate_trigger') {
            exec.handlePrepareAck(id, {
              session_id: msg.session_id,
              rotation_id: msg.rotation_id,
              epoch: msg.epoch,
              status: 'ok',
              key_fp: '0123456789abcdef',
            });
          }
          // Intentionally drop commit_ack -> COMMIT_INCOMPLETE
          return true;
        },
      },
      rotationAckTimeoutMs: 25,
      rotationMaxRetries: 0,
      rotationRetryDelayMs: 0,
    });

    const res = await exec.rotateSessionKey('KRS-ROT-FULL');
    expect(res.state).toBe('COMMIT_INCOMPLETE');
    expect(res.terminated).toBe(true);
    expect(res.tombstoned).toBe(true);
    expect(sm.getSession('KRS-ROT-FULL')).toBeNull();
    expect(sm.isTombstoned('KRS-ROT-FULL')).toBe(true);
  });
});

describe('C2-R2: Challenge isolation & multi-pending lifecycle', () => {
  test('nonexistent device IDs do not populate or exhaust per-device limiter', async () => {
    const env = makeEnv();
    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${env.server.address().port}`;
    try {
      const k = makeEd25519();
      env.app.locals.deviceRegistry.registerDevice('REAL-DEV', k.publicKey);

      for (let i = 0; i < 10; i += 1) {
        const r = await fetch(`${base}/api/device/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: `ghost-${i}` }),
        });
        expect(r.status).toBe(404);
      }

      const ok = await fetch(`${base}/api/device/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'REAL-DEV' }),
      });
      expect(ok.status).toBe(200);
    } finally {
      env.app.locals.webSocketServer.close();
      env.app.locals.sessionManager.stopCleanupTimer();
      await new Promise((r) => env.server.close(r));
      fs.rmSync(env.dir, { recursive: true, force: true });
    }
  });

  test('supports multiple independent pending challenges per device without overwrite DoS', () => {
    const sm = new SessionManager({ maxChallengesPerDevice: 2 });
    const k = makeEd25519();

    const c1 = sm.issueChallenge('DEV-M', crypto.randomBytes(32), 60);
    const c2 = sm.issueChallenge('DEV-M', crypto.randomBytes(32), 60);
    // Bounded per device
    expect(() => sm.issueChallenge('DEV-M', crypto.randomBytes(32), 60))
      .toThrow(/Too many pending challenges/);

    // Failed verification targeting c2 consumes ONLY c2; c1 remains valid!
    const badSig = Buffer.from('bad').toString('base64');
    expect(sm.verifyChallengeSignature('DEV-M', badSig, k.publicKey, c2.challengeId))
      .toEqual({ ok: false, reason: 'invalid_signature' });

    const sig1 = crypto.sign(null, Buffer.from(c1.nonce, 'utf8'), k.privateKey).toString('base64');
    expect(sm.verifyChallengeSignature('DEV-M', sig1, k.publicKey, c1.challengeId))
      .toEqual({ ok: true, challengeId: c1.challengeId });

    // Replaying c1 fails
    expect(sm.verifyChallengeSignature('DEV-M', sig1, k.publicKey, c1.challengeId).ok).toBe(false);
  });

  test('C2-R2: winning crossed-handshake supersedes existing HANDSHAKING session while preserving maxTombstones invariant', () => {
    // Case A: maxTombstones = 2 -> 1 superseded tombstone + 1 winning active session = 2 <= 2
    const sm = new SessionManager({ maxSessions: 5, maxTombstones: 2 });
    const first = sm.createSessionWithArbitration({ sourceDevice: 'dev-b', targetDevice: 'dev-a' });
    expect(first.ok).toBe(true);

    const winner = sm.createSessionWithArbitration({ sourceDevice: 'dev-a', targetDevice: 'dev-b' });
    expect(winner.ok).toBe(true);
    expect(winner.superseded.sessionId).toBe(first.session.sessionId);
    expect(sm.getSession(first.session.sessionId)).toBeNull();
    expect(sm.isTombstoned(first.session.sessionId)).toBe(true);
    expect(sm.sessions.size + sm.tombstones.size).toBe(2);
    expect(sm.sessions.size + sm.tombstones.size).toBeLessThanOrEqual(sm.maxTombstones);

    // Repeated termination of superseded ID must not double-count tombstones
    const tbCount = sm.tombstones.size;
    expect(sm.terminateSession(first.session.sessionId)).toBe(false);
    expect(sm.tombstones.size).toBe(tbCount);

    // Case B: maxTombstones = 1 -> old session still gets its reserved tombstone; new session rejected safely
    const smFull = new SessionManager({ maxSessions: 5, maxTombstones: 1 });
    const only = smFull.createSessionWithArbitration({ sourceDevice: 'dev-b', targetDevice: 'dev-a' });
    expect(only.ok).toBe(true);
    expect(() => smFull.createSessionWithArbitration({ sourceDevice: 'dev-a', targetDevice: 'dev-b' }))
      .toThrow(/Tombstone reservation capacity exceeded/);
    expect(smFull.getSession(only.session.sessionId)).toBeNull();
    expect(smFull.isTombstoned(only.session.sessionId)).toBe(true);
    expect(smFull.sessions.size + smFull.tombstones.size).toBe(1);
    expect(smFull.sessions.size + smFull.tombstones.size).toBeLessThanOrEqual(smFull.maxTombstones);
  });

  test('C2-R2: omitted challengeId allows single pending challenge, rejects multiple with ambiguous_challenge without consuming', () => {
    const sm = new SessionManager({ maxChallengesPerDevice: 3 });
    const k = makeEd25519();
    const sign = (n) => crypto.sign(null, Buffer.from(n, 'utf8'), k.privateKey).toString('base64');

    // Single pending + omitted ID -> succeeds
    const single = sm.issueChallenge('DEV-L', crypto.randomBytes(32), 60);
    expect(sm.verifyChallengeSignature('DEV-L', sign(single.nonce), k.publicKey))
      .toEqual({ ok: true, challengeId: single.challengeId });

    // Two pending + omitted ID -> explicit ambiguous_challenge, neither consumed
    const c1 = sm.issueChallenge('DEV-L', crypto.randomBytes(32), 60);
    const c2 = sm.issueChallenge('DEV-L', crypto.randomBytes(32), 60);
    expect(sm.verifyChallengeSignature('DEV-L', sign(c1.nonce), k.publicKey))
      .toEqual({ ok: false, reason: 'ambiguous_challenge' });
    expect(sm.challenges.get('DEV-L').size).toBe(2);

    // Explicit ID consumes only targeted challenge
    expect(sm.verifyChallengeSignature('DEV-L', sign(c1.nonce), k.publicKey, c1.challengeId))
      .toEqual({ ok: true, challengeId: c1.challengeId });
    expect(sm.challenges.get('DEV-L').size).toBe(1);
    expect(sm.verifyChallengeSignature('DEV-L', sign(c2.nonce), k.publicKey, c2.challengeId))
      .toEqual({ ok: true, challengeId: c2.challengeId });
  });
});

describe('C2-R3: Strict canonical base64 & mandatory envelope metadata', () => {
  test('rejects non-canonical base64 padding bits and missing metadata, relays valid canonical envelope unchanged', async () => {
    const env = makeEnv();
    await new Promise((r) => env.server.listen(0, '127.0.0.1', r));
    const port = env.server.address().port;
    try {
      const kA = makeEd25519();
      const kB = makeEd25519();
      env.app.locals.deviceRegistry.registerDevice('A', kA.publicKey);
      env.app.locals.deviceRegistry.registerDevice('B', kB.publicKey);
      env.app.locals.sessionManager.authenticatedDevices.set('A', { authenticatedAt: new Date().toISOString() });
      env.app.locals.sessionManager.authenticatedDevices.set('B', { authenticatedAt: new Date().toISOString() });
      env.app.locals.sessionManager.createSession({
        sessionId: 'KRS-C2R3',
        sourceDevice: 'A',
        targetDevice: 'B',
        status: 'active',
        handshakeState: 'ACTIVE',
      });

      const tokA = env.app.locals.sessionManager.issueWsToken('A', crypto.randomBytes(32), 30).token;
      const tokB = env.app.locals.sessionManager.issueWsToken('B', crypto.randomBytes(32), 30).token;
      const wsA = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { Authorization: `Bearer ${tokA}` } });
      const wsB = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { Authorization: `Bearer ${tokB}` } });
      await Promise.all([
        new Promise((r) => wsA.once('open', r)),
        new Promise((r) => wsB.once('open', r)),
      ]);

      const msgsA = [];
      const msgsB = [];
      wsA.on('message', (d) => msgsA.push(JSON.parse(d.toString('utf8'))));
      wsB.on('message', (d) => msgsB.push(JSON.parse(d.toString('utf8'))));

      const nonce = Buffer.alloc(12, 0x11).toString('base64');
      const canonTag = Buffer.alloc(16, 0x01).toString('base64');
      const nonCanonTag = canonTag.slice(0, -3) + 'B==';
      const ct = Buffer.from('secret-ciphertext').toString('base64');

      // 1. Non-canonical padding bits in tag -> malformed_envelope
      wsA.send(JSON.stringify({
        type: 'device_message', session_id: 'KRS-C2R3', target: 'B',
        suite: 'KAIROS-CLASSIC-01', epoch: 1, direction: 0, seq: 0,
        nonce, tag: nonCanonTag, ciphertext: ct,
      }));

      // 2. Missing seq / epoch / direction -> malformed_envelope
      wsA.send(JSON.stringify({
        type: 'device_message', session_id: 'KRS-C2R3', target: 'B',
        nonce, tag: canonTag, ciphertext: ct,
      }));

      // 3. Valid canonical envelope -> forwarded unchanged to B
      wsA.send(JSON.stringify({
        type: 'device_message', session_id: 'KRS-C2R3', target: 'B',
        suite: 'KAIROS-CLASSIC-01', epoch: 1, direction: 0, seq: 0,
        nonce, tag: canonTag, ciphertext: ct,
      }));

      await new Promise((r) => setTimeout(r, 80));
      expect(msgsA.filter((m) => m.reason === 'malformed_envelope').length).toBe(2);
      const forwarded = msgsB.find((m) => m.type === 'device_message');
      expect(forwarded).toBeDefined();
      expect(forwarded.ciphertext).toBe(ct);
      expect(forwarded.nonce).toBe(nonce);
      expect(forwarded.tag).toBe(canonTag);
      wsA.close();
      wsB.close();
    } finally {
      env.app.locals.webSocketServer.close();
      env.app.locals.sessionManager.stopCleanupTimer();
      await new Promise((r) => env.server.close(r));
      fs.rmSync(env.dir, { recursive: true, force: true });
    }
  });
});

describe('C2-R4: Logger normalization & safe serialization', () => {
  test('closes snake_case, Buffer, Error, and toJSON() bypasses while preserving safe diagnostics', () => {
    const err = new Error('contains-secret-abc');
    err.ws_token = 'secret-err-tok';
    const withToJson = {
      safe: 'keep-me',
      toJSON() { return { token: 'LEAKED-VIA-TOJSON', nested: { password: 'LEAK' } }; },
    };
    const input = {
      key: 'diagnostic-label',
      ws_token: 'SECRET1',
      SESSION_KEY: 'SECRET2',
      shared_secret: 'SECRET3',
      access_token: 'SECRET4',
      iv_base: 'SECRET5',
      k_i2r: 'SECRET6',
      rawBuf: Buffer.from('raw-secret-bytes'),
      err,
      sneaky: withToJson,
    };

    const out = sanitizeMeta(input);
    const json = JSON.stringify(out);
    expect(out.key).toBe('diagnostic-label');
    expect(out.ws_token).toBe('[REDACTED]');
    expect(out.SESSION_KEY).toBe('[REDACTED]');
    expect(out.shared_secret).toBe('[REDACTED]');
    expect(out.access_token).toBe('[REDACTED]');
    expect(out.iv_base).toBe('[REDACTED]');
    expect(out.k_i2r).toBe('[REDACTED]');
    expect(out.rawBuf).toBe('[Buffer:16B]');
    expect(out.err.name).toBe('Error');
    expect(out.err.message).toBe('[REDACTED]');
    expect(out.err.ws_token).toBe('[REDACTED]');
    expect(out.sneaky.safe).toBe('keep-me');
    expect(json).not.toContain('LEAKED-VIA-TOJSON');
    expect(json).not.toContain('contains-secret-abc');
    expect(json).not.toContain('raw-secret-bytes');
    // Original object untouched
    expect(input.ws_token).toBe('SECRET1');
  });
});
