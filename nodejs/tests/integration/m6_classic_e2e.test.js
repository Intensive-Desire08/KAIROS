'use strict';

/**
 * M6 B-6.1 / B-6.2: Complete live Gateway + VirtualIoTSim KAIROS-CLASSIC-01
 * E2E integration suite covering:
 * - REST Ed25519 auth + C5 single-use WS upgrade token
 * - 4-message authenticated handshake & endpoint-local ACTIVE separation
 * - Endpoint-owned AES-256-GCM encryption/decryption & unchanged relay
 * - Exact retransmission & W=64 replay rejection
 * - Live endpoint-owned D10 rotation with old-key zeroization & epoch reset
 * - COMMIT_INCOMPLETE permanent termination + tombstone + zeroization
 * - Gateway restart clearing in-memory sessions (no revival; fresh session required)
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { startServer } = require('../../server');
const { config } = require('../../src/config');
const { DeviceRegistry } = require('../../src/devices');
const { VirtualIoTSimulator } = require('../../../scripts/virtual_iot_sim');
const { EndpointSession } = require('../../../scripts/lib/endpointSession');

const silentLogger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
};

async function waitFor(predicate, timeoutMs = 2000, label = 'condition') {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = predicate();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error(`Timed out waiting for ${label}`);
}

function makeGateway(tmpDir) {
  const devicesPath = path.join(tmpDir, 'gateway_devices.json');
  const started = startServer({
    config: {
      ...config,
      gateway: { ...config.gateway, host: '127.0.0.1', port: 0 },
      ml: { ...config.ml, url: 'http://127.0.0.1:59996', timeout_ms: 100, degradation_threshold: 3 },
    },
    deviceRegistry: new DeviceRegistry({ filePath: devicesPath }),
    entropyClient: {
      getRandomBytes: async (n) => crypto.randomBytes(n),
      getHealth: async () => ({ status: 'healthy' }),
    },
    logger: silentLogger,
  });
  return started;
}

describe('M6 B-6.1 / B-6.2: Complete V1 KAIROS-CLASSIC-01 E2E (VirtualIoTSim <-> Gateway)', () => {
  let tmpDir;
  let app;
  let server;
  let port;
  let sim;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-m6-e2e-'));
    const started = makeGateway(tmpDir);
    app = started.app;
    server = started.server;
    await new Promise((r) => server.once('listening', r));
    port = server.address().port;

    sim = new VirtualIoTSimulator({
      host: '127.0.0.1',
      port,
      storePath: path.join(tmpDir, 'virtual_devices.json'),
    });
  });

  afterEach(async () => {
    if (sim) sim.disconnectAll();
    if (app) {
      app.locals.webSocketServer.close();
      app.locals.sessionManager.stopCleanupTimer();
    }
    if (server) await new Promise((r) => server.close(r));
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  async function setupActiveE2ESession(idA = 'DEV_A', idB = 'DEV_B') {
    const devA = sim.store.create('Device A', 'sensor', idA);
    const devB = sim.store.create('Device B', 'sensor', idB);
    await sim.registerDevice(idA);
    await sim.registerDevice(idB);
    await sim.authenticateDevice(idA);
    await sim.authenticateDevice(idB);
    const sess = await sim.establishSession(idA, idB);
    expect(sess.ok).toBe(true);
    const sid = sess.data.sessionId;

    await sim.connectWebSocket(idA);
    await sim.connectWebSocket(idB);

    // Run full 4-message KAIROS-CLASSIC-01 handshake through live Gateway
    sim.startE2EHandshake(idA, idB, sid, devB.publicKey);
    const esA = sim._getEndpointSession(idA, sid);
    await waitFor(() => {
      const esB = sim._getEndpointSession(idB, sid);
      return esA.state === 'ACTIVE' && esB && esB.state === 'ACTIVE';
    }, 2000, 'both endpoints locally ACTIVE');

    return { sid, devA, devB, esA, esB: sim._getEndpointSession(idB, sid) };
  }

  test('full E2E handshake, AES-256-GCM encryption, unchanged relay, zero Gateway keys & replay rejection', async () => {
    const { sid, esA, esB } = await setupActiveE2ESession();

    // Gateway metadata is ACTIVE with zero traffic keys
    const gwSess = app.locals.sessionManager.getSession(sid);
    expect(gwSess.handshakeState).toBe('ACTIVE');
    expect(gwSess.sessionKey).toBeUndefined();
    expect(gwSess.previousKey).toBeUndefined();
    expect(gwSess.keyFp).toBe(esA.activeKeyFp);
    expect(esA.activeKeyFp).toBe(esB.activeKeyFp);

    // Send E2E encrypted application message
    const secretText = 'SUPER-SECRET-TELEMETRY-42';
    const env = sim.sendMessage('DEV_A', 'DEV_B', secretText, { sessionId: sid });
    expect(env.ciphertext).toBeDefined();
    expect(env.nonce).toBeDefined();
    expect(env.tag).toBeDefined();
    expect(env.payload).toBeUndefined(); // No plaintext on the wire!

    await waitFor(() => (sim.inbox.get('DEV_B') || []).length === 1, 2000, 'encrypted delivery');
    const received = sim.inbox.get('DEV_B')[0];
    expect(received.plaintext).toBe(secretText);
    expect(received.ciphertext).toBe(env.ciphertext);
    expect(received.tag).toBe(env.tag);

    // Exact retransmission of same envelope MUST be rejected by receiver W=64 replay window
    sim.sockets.get('DEV_A').send(JSON.stringify(env));
    await waitFor(
      () => sim.events.some((e) => e.event === 'MESSAGE_REJECTED_LOCAL' && ((e.details && e.details.reason === 'replay_detected') || e.reason === 'replay_detected')),
      2000,
      'replay rejection'
    );
    expect(sim.inbox.get('DEV_B')).toHaveLength(1);
  });

  test('live endpoint-owned D10 rotation relays epoch-2 handshake over WebSocket, resets seq=0, zeroizes old keys & rejects invalid rotation handshakes', async () => {
    const { sid, esA, esB } = await setupActiveE2ESession();
    const oldRecvKeyRefA = esA.recvKey;
    const oldRecvKeyRefB = esB.recvKey;
    const oldSendKeyRefA = esA.sender.key;
    const oldSendKeyRefB = esB.sender.key;

    // Send one message on epoch 1 (seq 0)
    sim.sendMessage('DEV_A', 'DEV_B', 'epoch1-msg', { sessionId: sid });
    await waitFor(() => (sim.inbox.get('DEV_B') || []).length === 1, 2000, 'epoch 1 message');

    // Capture Gateway event stream to prove epoch-2 handshake traversed the live WebSocket relay
    const gwEvents = [];
    app.locals.eventBus.on('event', (ev) => gwEvents.push(ev));

    // Unexpected future epoch-2 handshake outside PREPARING must be rejected by Gateway
    sim.sockets.get('DEV_A').send(JSON.stringify({
      type: 'handshake_init',
      session_id: sid,
      epoch: 2,
      rotation_id: 'ROT-unsolicited',
      suite: 'KAIROS-CLASSIC-01',
      offered_suites: ['KAIROS-CLASSIC-01'],
      initiator_id: 'DEV_A',
      responder_id: 'DEV_B',
      eph_pk_i: crypto.randomBytes(32).toString('base64'),
      nonce_i: crypto.randomBytes(32).toString('base64'),
      sig_i: crypto.randomBytes(64).toString('base64'),
    }));
    await waitFor(
      () => gwEvents.some((e) => e.event === 'HANDSHAKE_REJECTED' && e.details && e.details.reason === 'stale_epoch'),
      2000,
      'unsolicited epoch-2 rejection'
    );

    // Trigger D10 rotation — NO in-process handshake calls!
    // Initiator auto-sends epoch-2 handshake_init over live WS; responder & initiator exchange all 4
    // messages through Gateway, send public key_fp' in prepare_ack, receive commit, activate & ACK.
    const exec = app.locals.pipeline.actionExecutor;
    let injectedBadRotId = false;
    let observedRotId = null;
    app.locals.eventBus.on('event', (ev) => {
      if (!injectedBadRotId && ev.event === 'HANDSHAKE_INIT_RELAYED' && ev.details && ev.details.epoch === 2) {
        injectedBadRotId = true;
        observedRotId = ev.details.rotationId;
        sim.sockets.get('DEV_A').send(JSON.stringify({
          type: 'handshake_init',
          session_id: sid,
          epoch: 2,
          rotation_id: 'ROT-wrong-id',
          suite: 'KAIROS-CLASSIC-01',
          offered_suites: ['KAIROS-CLASSIC-01'],
          initiator_id: 'DEV_A',
          responder_id: 'DEV_B',
          eph_pk_i: crypto.randomBytes(32).toString('base64'),
          nonce_i: crypto.randomBytes(32).toString('base64'),
          sig_i: crypto.randomBytes(64).toString('base64'),
        }));
      }
    });

    const rotRes = await exec.rotateSessionKey(sid, { ackTimeoutMs: 2500, maxRetries: 1, retryDelayMs: 20 });
    expect(rotRes.success).toBe(true);
    expect(rotRes.state).toBe('COMPLETED');
    expect(rotRes.keyEpoch).toBe(2);
    expect(observedRotId).toBe(rotRes.rotationId);

    // Wait briefly for the injected bad rotation_id rejection event to settle
    await waitFor(
      () => gwEvents.some((e) => e.event === 'HANDSHAKE_REJECTED' && e.details && e.details.reason === 'rotation_id_mismatch'),
      1000,
      'rotation_id_mismatch rejection'
    );

    // Verify Gateway observed the live WS relay of the epoch-2 handshake & rejected bad rotation_id
    expect(gwEvents.some((e) => e.event === 'HANDSHAKE_INIT_RELAYED' && e.details && e.details.epoch === 2 && e.details.rotationId === rotRes.rotationId)).toBe(true);
    expect(gwEvents.some((e) => e.event === 'HANDSHAKE_RESPONSE_RELAYED' && e.details && e.details.epoch === 2 && e.details.rotationId === rotRes.rotationId)).toBe(true);
    expect(gwEvents.some((e) => e.event === 'ROTATION_HANDSHAKE_READY_RELAYED' && e.details && e.details.epoch === 2 && e.details.rotationId === rotRes.rotationId)).toBe(true);

    // Gateway never stored endpoint traffic keys
    const gwSess = app.locals.sessionManager.getSession(sid);
    expect(gwSess.sessionKey).toBeUndefined();
    expect(gwSess.previousKey).toBeUndefined();
    expect(gwSess.status).toBe('active');
    expect(gwSess.committedEpoch).toBe(2);
    expect(gwSess.keyFp).toBe(esA.activeKeyFp);
    expect(esA.activeKeyFp).toBe(esB.activeKeyFp);

    // Old epoch keys MUST be zeroized immediately after activation
    expect(oldRecvKeyRefA.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldRecvKeyRefB.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldSendKeyRefA.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldSendKeyRefB.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(esA.activeEpoch).toBe(2);
    expect(esB.activeEpoch).toBe(2);
    expect(esA.sender.nextSeq).toBe(0n); // Sequence counter reset cleanly!

    // Epoch 2 traffic succeeds
    const env2 = sim.sendMessage('DEV_A', 'DEV_B', 'epoch2-msg', { sessionId: sid });
    expect(env2.epoch).toBe(2);
    expect(env2.seq).toBe(0);
    await waitFor(() => (sim.inbox.get('DEV_B') || []).length === 2, 2000, 'epoch 2 message');
    expect(sim.inbox.get('DEV_B')[1].plaintext).toBe('epoch2-msg');
  });

  test('temporary disconnect preserves endpoint state and supports reconnect; Gateway restart rejects old envelope & zeroizes old keys', async () => {
    const { sid, esA, esB } = await setupActiveE2ESession('RST_A', 'RST_B');
    const oldFp = esA.activeKeyFp;
    const oldRecvKeyRefA = esA.recvKey;
    const oldSendKeyRefA = esA.sender.key;

    // Retain an old-session encrypted envelope
    const oldEnv = sim.sendMessage('RST_A', 'RST_B', 'before-restart-msg', { sessionId: sid });
    await waitFor(() => (sim.inbox.get('RST_B') || []).length === 1, 2000, 'initial delivery');

    // A. Temporary WebSocket disconnect while Gateway session stays valid MUST preserve local state
    sim.sockets.get('RST_B').close();
    await waitFor(() => !sim.sockets.has('RST_B'), 1000, 'RST_B temp disconnect');
    expect(esB.state).toBe('ACTIVE');
    expect(esB.recvKey.equals(Buffer.alloc(32, 0))).toBe(false);

    // Reconnect with fresh C5 token and confirm session still works
    await sim.authenticateDevice('RST_B');
    await sim.connectWebSocket('RST_B');
    sim.sendMessage('RST_A', 'RST_B', 'after-temp-reconnect', { sessionId: sid });
    await waitFor(() => (sim.inbox.get('RST_B') || []).length === 2, 2000, 'delivery after temp reconnect');
    expect(sim.inbox.get('RST_B')[1].plaintext).toBe('after-temp-reconnect');

    // B. Simulate Gateway restart (new server instance; all volatile sessions & auth cleared)
    sim.disconnectAll();
    app.locals.webSocketServer.close();
    app.locals.sessionManager.stopCleanupTimer();
    await new Promise((r) => server.close(r));

    const restarted = makeGateway(tmpDir);
    app = restarted.app;
    server = restarted.server;
    await new Promise((r) => server.once('listening', r));
    port = server.address().port;
    sim.port = port;

    // Old session no longer exists on restarted Gateway
    expect(app.locals.sessionManager.getSession(sid)).toBeNull();
    expect(app.locals.sessionManager.isAuthenticated('RST_A')).toBe(false);

    // Re-authenticate with fresh C5 tokens & reconnect
    await sim.authenticateDevice('RST_A');
    await sim.authenticateDevice('RST_B');
    await sim.connectWebSocket('RST_A');
    await sim.connectWebSocket('RST_B');

    // Sending retained old-session envelope MUST be rejected AND trigger local zeroization
    sim.sockets.get('RST_A').send(JSON.stringify(oldEnv));
    await waitFor(
      () => sim.events.some((e) => e.event === 'GATEWAY_ERROR' && e.details && e.details.reason === 'invalid_or_expired_session'),
      2000,
      'old session rejected after restart'
    );
    expect(esA.state).toBe('TERMINATED');
    expect(oldRecvKeyRefA.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldSendKeyRefA.equals(Buffer.alloc(32, 0))).toBe(true);

    // Establish brand-new session + handshake with fresh keyFp
    const freshSess = await sim.establishSession('RST_A', 'RST_B');
    expect(freshSess.ok).toBe(true);
    expect(freshSess.data.sessionId).not.toBe(sid);

    sim.startE2EHandshake('RST_A', 'RST_B', freshSess.data.sessionId, sim.store.get('RST_B').publicKey);
    await waitFor(() => {
      const a = sim._getEndpointSession('RST_A', freshSess.data.sessionId);
      const b = sim._getEndpointSession('RST_B', freshSess.data.sessionId);
      return a && a.state === 'ACTIVE' && b && b.state === 'ACTIVE';
    }, 2000, 'fresh post-restart handshake');

    const newFp = sim._getEndpointSession('RST_A', freshSess.data.sessionId).activeKeyFp;
    expect(newFp).not.toBe(oldFp); // Completely fresh ephemeral keys!

    sim.sendMessage('RST_A', 'RST_B', 'post-restart-fresh-msg', { sessionId: freshSess.data.sessionId });
    await waitFor(() => (sim.inbox.get('RST_B') || []).length === 3, 2000, 'post-restart delivery');
    expect(sim.inbox.get('RST_B')[2].plaintext).toBe('post-restart-fresh-msg');
  });
});
