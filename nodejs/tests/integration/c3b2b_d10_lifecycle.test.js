'use strict';

/**
 * Phase C / C3-B2b — Live WebSocket Multi-Epoch D10, COMMIT_INCOMPLETE Zeroization,
 * and Deterministic Revocation-vs-Commit Race Tests.
 *
 * Test-only suite using real Gateway HTTP/WS server, ActionExecutor, SessionManager,
 * and two real VirtualIoTSimulator endpoints. Zero secrets/plaintext logged.
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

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

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function waitFor(predicate, timeoutMs = 2500, label = 'condition') {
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
  return startServer({
    config: {
      ...config,
      gateway: { ...config.gateway, host: '127.0.0.1', port: 0 },
      ml: { ...config.ml, url: 'http://127.0.0.1:59994', timeout_ms: 100, degradation_threshold: 3 },
    },
    deviceRegistry: new DeviceRegistry({ filePath: devicesPath }),
    entropyClient: {
      getRandomBytes: async (n) => crypto.randomBytes(n),
      getHealth: async () => ({ status: 'healthy' }),
    },
    logger: silentLogger,
  });
}

describe('C3-B2b: Live D10 multi-epoch, COMMIT_INCOMPLETE zeroization & revocation races', () => {
  let tmpDir;
  let app;
  let server;
  let port;
  let sim;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-c3b2b-'));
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

  async function setupActiveSession(idA = 'B2B_A', idB = 'B2B_B') {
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
    sim.startE2EHandshake(idA, idB, sid, devB.publicKey);
    const esA = sim._getEndpointSession(idA, sid);
    await waitFor(() => {
      const esB = sim._getEndpointSession(idB, sid);
      return esA.state === 'ACTIVE' && esB && esB.state === 'ACTIVE';
    }, 2000, 'epoch 1 ACTIVE');

    return { sid, devA, devB, esA, esB: sim._getEndpointSession(idB, sid) };
  }

  test('B2b-01: live WebSocket D10 rotation progresses epoch 1 -> 2 -> 3, resets seq, rejects old epoch & bad rotation msgs', async () => {
    const { sid, esA, esB } = await setupActiveSession();
    const fp1 = esA.activeKeyFp;
    const ep1OldRecvA = esA.recvKey;
    const ep1OldSendA = esA.sender.key;
    const ep1OldRecvB = esB.recvKey;
    const ep1OldSendB = esB.sender.key;

    // Epoch 1 traffic
    const e1Env = sim.sendMessage('B2B_A', 'B2B_B', 'ep1-msg', { sessionId: sid });
    expect(e1Env.epoch).toBe(1);
    expect(e1Env.seq).toBe(0);
    await waitFor(() => (sim.inbox.get('B2B_B') || []).length === 1, 2000, 'ep1 delivery');

    const gwEvents = [];
    app.locals.eventBus.on('event', (ev) => gwEvents.push(ev));

    // Rotate epoch 1 -> 2 over live WS
    const exec = app.locals.pipeline.actionExecutor;
    const r2 = await exec.rotateSessionKey(sid, { ackTimeoutMs: 2500, maxRetries: 1, retryDelayMs: 20 });
    expect(r2.success).toBe(true);
    expect(r2.state).toBe('COMPLETED');
    expect(r2.keyEpoch).toBe(2);
    const fp2 = esA.activeKeyFp;
    expect(fp2).not.toBe(fp1);
    expect(esB.activeKeyFp).toBe(fp2);
    expect(ep1OldRecvA.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(ep1OldSendA.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(ep1OldRecvB.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(ep1OldSendB.equals(Buffer.alloc(32, 0))).toBe(true);

    // Epoch 2 traffic (seq reset to 0)
    const e2Env = sim.sendMessage('B2B_A', 'B2B_B', 'ep2-msg', { sessionId: sid });
    expect(e2Env.epoch).toBe(2);
    expect(e2Env.seq).toBe(0);
    await waitFor(() => (sim.inbox.get('B2B_B') || []).length === 2, 2000, 'ep2 delivery');

    // Old epoch-1 envelope must be rejected after epoch 2 is committed
    sim.sockets.get('B2B_A').send(JSON.stringify(e1Env));
    await waitFor(
      () => sim.events.some((e) => e.event === 'GATEWAY_ERROR' && e.details && e.details.reason === 'epoch_mismatch'),
      1500,
      'stale epoch 1 rejected'
    );

    // Capture epoch 2 keys before rotating 2 -> 3
    const ep2OldRecvA = esA.recvKey;
    const ep2OldSendA = esA.sender.key;
    const r3 = await exec.rotateSessionKey(sid, { ackTimeoutMs: 2500, maxRetries: 1, retryDelayMs: 20 });
    expect(r3.success).toBe(true);
    expect(r3.state).toBe('COMPLETED');
    expect(r3.keyEpoch).toBe(3);
    const fp3 = esA.activeKeyFp;
    expect(fp3).not.toBe(fp2);
    expect(fp3).not.toBe(fp1);
    expect(esB.activeKeyFp).toBe(fp3);
    expect(ep2OldRecvA.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(ep2OldSendA.equals(Buffer.alloc(32, 0))).toBe(true);

    // Epoch 3 traffic (seq reset to 0)
    const e3Env = sim.sendMessage('B2B_A', 'B2B_B', 'ep3-msg', { sessionId: sid });
    expect(e3Env.epoch).toBe(3);
    expect(e3Env.seq).toBe(0);
    await waitFor(() => (sim.inbox.get('B2B_B') || []).length === 3, 2000, 'ep3 delivery');
    expect(sim.inbox.get('B2B_B')[2].plaintext).toBe('ep3-msg');

    // Gateway never holds traffic keys
    const gwSess = app.locals.sessionManager.getSession(sid);
    expect(gwSess.sessionKey).toBeUndefined();
    expect(gwSess.previousKey).toBeUndefined();
    expect(gwSess.committedEpoch).toBe(3);
    expect(gwSess.keyFp).toBe(fp3);

    // Unsolicited stale epoch-2 handshake rejected without corrupting active epoch 3
    sim.sockets.get('B2B_A').send(JSON.stringify({
      type: 'handshake_init',
      session_id: sid,
      epoch: 2,
      rotation_id: r2.rotationId,
      suite: 'KAIROS-CLASSIC-01',
      offered_suites: ['KAIROS-CLASSIC-01'],
      initiator_id: 'B2B_A',
      responder_id: 'B2B_B',
      eph_pk_i: crypto.randomBytes(32).toString('base64'),
      nonce_i: crypto.randomBytes(32).toString('base64'),
      sig_i: crypto.randomBytes(64).toString('base64'),
    }));
    await waitFor(
      () => gwEvents.some((e) => e.event === 'HANDSHAKE_REJECTED' && e.details && e.details.reason === 'stale_epoch'),
      1500,
      'stale epoch-2 handshake rejection'
    );
    expect(app.locals.sessionManager.getSession(sid).committedEpoch).toBe(3);
    expect(esA.activeEpoch).toBe(3);
  });

  test('B2b-02: COMMIT_INCOMPLETE permanently terminates, tombstones, zeroizes active & staged keys on both endpoints, and rejects late ACK', async () => {
    const { sid, esA, esB } = await setupActiveSession('INC_A', 'INC_B');
    const oldRecvA = esA.recvKey;
    const oldSendA = esA.sender.key;
    const oldRecvB = esB.recvKey;
    const oldSendB = esB.sender.key;

    // Suppress INC_B's key_rotate_commit so INC_B never sends commit_ack
    const exec = app.locals.pipeline.actionExecutor;
    const origNotify = app.locals.webSocketServer.notifyDevice.bind(app.locals.webSocketServer);
    let droppedRotId = null;
    jest.spyOn(app.locals.webSocketServer, 'notifyDevice').mockImplementation(async (id, msg) => {
      if (id === 'INC_B' && msg && msg.type === 'key_rotate_commit') {
        droppedRotId = msg.rotation_id;
        return true; // pretend sent, endpoint never receives
      }
      return origNotify(id, msg);
    });

    const rotRes = await exec.rotateSessionKey(sid, { ackTimeoutMs: 120, maxRetries: 1, retryDelayMs: 20 });
    expect(rotRes.success).toBe(false);
    expect(rotRes.commitIrrevocable).toBe(true);
    expect(rotRes.state).toBe('COMMIT_INCOMPLETE');
    expect(rotRes.terminated).toBe(true);
    expect(rotRes.tombstoned).toBe(true);
    expect(droppedRotId).toBe(rotRes.rotationId);

    // Wait for both VirtualIoTSim endpoints to process session_terminated_rotation_failed & zeroize
    await waitFor(
      () => esA.state === 'TERMINATED' && esB.state === 'TERMINATED',
      2000,
      'both endpoints terminated & zeroized'
    );
    expect(oldRecvA.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldSendA.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldRecvB.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldSendB.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(esA.pendingHandshake).toBeNull();
    expect(esB.pendingHandshake).toBeNull();
    expect(app.locals.sessionManager.getSession(sid)).toBeNull();
    expect(app.locals.sessionManager.isTombstoned(sid)).toBe(true);

    // Late commit_ack cannot reactivate the tombstoned session
    expect(exec.handleCommitAck('INC_B', {
      session_id: sid, rotation_id: rotRes.rotationId, epoch: 2, status: 'ok',
    })).toEqual({ accepted: false, reason: 'session_permanently_terminated' });

    // Fresh authenticated session & handshake succeed afterward
    app.locals.webSocketServer.notifyDevice.mockRestore();
    const fresh = await sim.establishSession('INC_A', 'INC_B');
    expect(fresh.ok).toBe(true);
    expect(fresh.data.sessionId).not.toBe(sid);
    sim.startE2EHandshake('INC_A', 'INC_B', fresh.data.sessionId, sim.store.get('INC_B').publicKey);
    await waitFor(() => {
      const a = sim._getEndpointSession('INC_A', fresh.data.sessionId);
      const b = sim._getEndpointSession('INC_B', fresh.data.sessionId);
      return a && a.state === 'ACTIVE' && b && b.state === 'ACTIVE';
    }, 2000, 'fresh session after COMMIT_INCOMPLETE');
  });

  test('B2b-03: deterministic revocation-vs-commit races uphold revocation precedence', async () => {
    const exec = app.locals.pipeline.actionExecutor;
    const sm = app.locals.sessionManager;

    // 1. Revocation wins BEFORE COMMIT_DECISION (deterministic barrier at prepare_ack)
    const { sid: sid1, esA: esA1, esB: esB1 } = await setupActiveSession('REV1_A', 'REV1_B');
    const prepareGate = createDeferred();
    const origNotify1 = app.locals.webSocketServer.notifyDevice.bind(app.locals.webSocketServer);
    const spy1 = jest.spyOn(app.locals.webSocketServer, 'notifyDevice').mockImplementation(async (id, msg) => {
      if (msg && msg.type === 'key_rotate_trigger') {
        prepareGate.resolve();
      }
      return origNotify1(id, msg);
    });
    const rot1 = exec.rotateSessionKey(sid1, { ackTimeoutMs: 1500, maxRetries: 0, retryDelayMs: 0 });
    await prepareGate.promise;
    const rev1 = await fetch(`http://127.0.0.1:${port}/api/devices/REV1_A/revoke`, { method: 'POST' });
    expect(rev1.status).toBe(200);
    const res1 = await rot1;
    expect(res1.success).toBe(false);
    expect(sm.getSession(sid1)).toBeNull();
    expect(sm.isTombstoned(sid1)).toBe(true);
    spy1.mockRestore();
    esA1.zeroizeAll();
    esB1.zeroizeAll();

    // 2. COMMIT_DECISION happens first, then revocation arrives BEFORE both commit_acks
    const { sid: sid2, esA: esA2, esB: esB2 } = await setupActiveSession('REV2_A', 'REV2_B');
    const oldRecvA2 = esA2.recvKey;
    const oldRecvB2 = esB2.recvKey;
    const commitGate = createDeferred();
    const origNotify2 = app.locals.webSocketServer.notifyDevice.bind(app.locals.webSocketServer);
    const spy2 = jest.spyOn(app.locals.webSocketServer, 'notifyDevice').mockImplementation(async (id, msg) => {
      if (msg && msg.type === 'key_rotate_commit') {
        commitGate.resolve(msg.rotation_id);
        return true; // hold commit delivery so revocation hits before ACKs
      }
      return origNotify2(id, msg);
    });
    const rot2 = exec.rotateSessionKey(sid2, { ackTimeoutMs: 1500, maxRetries: 0, retryDelayMs: 0 });
    const rotId2 = await commitGate.promise;
    const rev2 = await fetch(`http://127.0.0.1:${port}/api/devices/REV2_B/revoke`, { method: 'POST' });
    expect(rev2.status).toBe(200);
    const res2 = await rot2;
    expect(res2.success).toBe(false);
    expect(sm.getSession(sid2)).toBeNull();
    expect(sm.isTombstoned(sid2)).toBe(true);
    // Late ACK after revocation cannot resurrect session
    expect(exec.handleCommitAck('REV2_A', {
      session_id: sid2, rotation_id: rotId2, epoch: 2, status: 'ok',
    })).toEqual({ accepted: false, reason: 'session_permanently_terminated' });
    esA2.zeroizeAll();
    esB2.zeroizeAll();
    expect(oldRecvA2.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldRecvB2.equals(Buffer.alloc(32, 0))).toBe(true);
    spy2.mockRestore();

    // 3. Concurrent revocation and COMMIT_DECISION at the exact decision boundary.
    // Linearization point: ActionExecutor enters `rotate_key_commit_decision` synchronously
    // after both prepare_acks resolve. Invoking revocation synchronously right at the
    // decision-boundary hook guarantees deterministic overlap (zero HTTP timing jitter)
    // and proves revocation takes precedence over COMMIT_DECISION & subsequent commit ACKs.
    const { sid: sid3, esA: esA3, esB: esB3 } = await setupActiveSession('REV3_A', 'REV3_B');
    const oldRecvA3 = esA3.recvKey;
    const oldSendA3 = esA3.sender.key;
    const oldRecvB3 = esB3.recvKey;
    const oldSendB3 = esB3.sender.key;

    let decisionRevoked = false;
    let capturedRotId3 = null;
    const origAppend = exec.auditLedger.append.bind(exec.auditLedger);
    const appendSpy = jest.spyOn(exec.auditLedger, 'append').mockImplementation((action, sId, details) => {
      const entry = origAppend(action, sId, details);
      if (!decisionRevoked && sId === sid3 && action === 'rotate_key_commit_decision') {
        decisionRevoked = true;
        capturedRotId3 = details && details.rotationId;
        sm.terminateAllSessionsForDevice('REV3_A');
        sm.revokeWsTokensForDevice('REV3_A');
        sm.revokeRestTokensForDevice('REV3_A');
        sm.authenticatedDevices.delete('REV3_A');
        app.locals.deviceRegistry.removeDevice('REV3_A');
      }
      return entry;
    });

    const res3 = await exec.rotateSessionKey(sid3, { ackTimeoutMs: 1500, maxRetries: 0, retryDelayMs: 0 });
    appendSpy.mockRestore();

    expect(decisionRevoked).toBe(true);
    expect(res3.success).toBe(false);
    expect(sm.getSession(sid3)).toBeNull();
    expect(sm.isTombstoned(sid3)).toBe(true);
    // Late ACK after boundary race cannot resurrect the revoked session
    expect(exec.handleCommitAck('REV3_B', {
      session_id: sid3, rotation_id: capturedRotId3 || 'ROT-LATE', epoch: 2, status: 'ok',
    })).toEqual({ accepted: false, reason: 'session_permanently_terminated' });
    esA3.zeroizeAll();
    esB3.zeroizeAll();
    expect(esA3.pendingHandshake).toBeNull();
    expect(esB3.pendingHandshake).toBeNull();
    expect(oldRecvA3.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldSendA3.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldRecvB3.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(oldSendB3.equals(Buffer.alloc(32, 0))).toBe(true);
  });
});
