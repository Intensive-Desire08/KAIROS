'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const { createApp } = require('../../server');
const { DeviceRegistry } = require('../../src/devices/registry');
const { SessionManager } = require('../../src/sessions/manager');
const { SUITE_CLASSIC_01 } = require('../../src/crypto/classicProtocol');

function makeEd25519() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

describe('M3 B-3.1: SessionManager metadata-only, tombstones & arbitration', () => {
  test('createSession() stores metadata only (zero traffic keys) and tombstones terminated IDs', () => {
    const sm = new SessionManager({ maxLifetimeSeconds: 60 });
    const s = sm.createSession({
      sessionId: 'KRS-META01',
      sourceDevice: 'dev-a',
      targetDevice: 'dev-b',
      status: 'handshaking',
      handshakeState: 'HANDSHAKING',
    });

    expect(s.sessionKey).toBeUndefined();
    expect(s.previousKey).toBeUndefined();
    expect(s.suite).toBe(SUITE_CLASSIC_01);
    expect(s.committedEpoch).toBe(1);
    expect(s.pairKey).toBe('dev-a\0dev-b');

    expect(sm.terminateSession('KRS-META01')).toBe(true);
    expect(sm.isTombstoned('KRS-META01')).toBe(true);
    expect(() => sm.createSession({
      sessionId: 'KRS-META01',
      sourceDevice: 'dev-a',
      targetDevice: 'dev-b',
    })).toThrow(/permanently terminated/);
  });

  test('createSessionWithArbitration() enforces smaller initiator_id wins, loser tombstoning & no active overwrite', () => {
    const sm = new SessionManager();

    // Larger initiator starts first -> HANDSHAKING
    const r1 = sm.createSessionWithArbitration({ sourceDevice: 'dev-b', targetDevice: 'dev-a' });
    expect(r1.ok).toBe(true);
    expect(r1.session.handshakeState).toBe('HANDSHAKING');

    // Smaller initiator arrives concurrently -> wins; dev-b's session is superseded & tombstoned
    const r2 = sm.createSessionWithArbitration({ sourceDevice: 'dev-a', targetDevice: 'dev-b' });
    expect(r2.ok).toBe(true);
    expect(r2.superseded.sessionId).toBe(r1.session.sessionId);
    expect(sm.isTombstoned(r1.session.sessionId)).toBe(true);
    expect(sm.getSession(r1.session.sessionId)).toBeNull();

    // Now larger initiator arrives while smaller initiator is pending -> rejected & tombstoned
    const r3 = sm.createSessionWithArbitration({ sourceDevice: 'dev-b', targetDevice: 'dev-a' });
    expect(r3.ok).toBe(false);
    expect(r3.reason).toBe('handshake_superseded_by_peer');
    expect(r3.winningSessionId).toBe(r2.session.sessionId);
    expect(sm.isTombstoned(r3.losingSessionId)).toBe(true);

    // Once active, neither device can silently replace the active session
    r2.session.status = 'active';
    r2.session.handshakeState = 'ACTIVE';
    const r4 = sm.createSessionWithArbitration({ sourceDevice: 'dev-a', targetDevice: 'dev-b' });
    expect(r4.ok).toBe(false);
    expect(r4.reason).toBe('session_already_active');
  });
});

describe('M3 B-3.2: POST /api/session/request arbitration & zero Gateway keygen', () => {
  test('never calls entropyClient on session request, validates offered_suites, keeps /api/session/key absent', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-m3-'));
    const entropySpy = jest.fn(async (n) => crypto.randomBytes(n));
    const reg = new DeviceRegistry({ filePath: path.join(dir, 'devices.json') });
    const app = createApp({
      deviceRegistry: reg,
      entropyClient: {
        getRandomBytes: entropySpy,
        getHealth: async () => ({ status: 'healthy' }),
      },
    });
    const server = http.createServer(app);
    app.locals.webSocketServer.attach(server);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;

    try {
      const kA = makeEd25519();
      const kB = makeEd25519();
      reg.registerDevice('DEV-A', kA.publicKey);
      reg.registerDevice('DEV-B', kB.publicKey);
      app.locals.sessionManager.authenticatedDevices.set('DEV-A', { authenticatedAt: new Date().toISOString() });
      app.locals.sessionManager.authenticatedDevices.set('DEV-B', { authenticatedAt: new Date().toISOString() });
      const tokA = app.locals.sessionManager.issueRestToken('DEV-A', crypto.randomBytes(32)).token;

      // Invalid/unsorted offered_suites -> 400
      const badSuite = await fetch(`http://127.0.0.1:${port}/api/session/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({
          sourceDevice: 'DEV-A',
          targetDevice: 'DEV-B',
          offered_suites: ['KAIROS-Z', 'KAIROS-A'],
        }),
      });
      expect(badSuite.status).toBe(400);

      // Valid session request -> 201, zero entropy calls, no challenge, no key
      const okRes = await fetch(`http://127.0.0.1:${port}/api/session/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({ sourceDevice: 'DEV-A', targetDevice: 'DEV-B' }),
      });
      expect(okRes.status).toBe(201);
      const body = await okRes.json();
      expect(body.suite).toBe(SUITE_CLASSIC_01);
      expect(body.epoch).toBe(1);
      expect(body.handshakeState).toBe('HANDSHAKING');
      expect(body.peerEd25519PublicKey).toBe(kB.publicKey);
      expect(body.challenge).toBeUndefined();
      expect(body.sessionKey).toBeUndefined();
      expect(entropySpy).not.toHaveBeenCalled();

      // Retired /api/session/key remains 404
      const retired = await fetch(`http://127.0.0.1:${port}/api/session/key`, { method: 'POST' });
      expect(retired.status).toBe(404);
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
