'use strict';

const crypto = require('crypto');
const http = require('http');
const os = require('os');
const path = require('path');
const fs = require('fs');

const { VirtualIoTSimulator, DeviceStore } = require('../../../scripts/virtual_iot_sim');
const { CryptoEngine } = require('../../src/crypto/cryptoEngine');
const { SessionManager } = require('../../src/sessions/manager');
const { DeviceRegistry } = require('../../src/devices/registry');
const { GatewayWebSocketServer } = require('../../src/websocket/server');
const { GatewayPipeline } = require('../../src/gateway/pipeline');
const { Blocklist } = require('../../src/policy/blocklist');

function makeTempFile(prefix) {
  return path.join(os.tmpdir(), `${prefix}_${Date.now()}_${Math.random().toString(36).slice(2, 6)}.json`);
}

describe('VirtualIoTSim D10 client-side protocol handlers', () => {
  test('prepare -> commit -> abort -> session_sync lifecycle without leaking raw keys', async () => {
    const storePath = makeTempFile('vis_d10_store');
    const store = new DeviceStore(storePath);
    const dev = store.create('TestA', 'sensor', 'DEV_A');
    const sim = new VirtualIoTSimulator({ store });
    const engine = new CryptoEngine();

    const sent = [];
    const mockWs = {
      readyState: 1, // WebSocket.OPEN
      send: (raw) => sent.push(JSON.parse(raw)),
    };

    try {
      const key1 = crypto.randomBytes(32);
      const env1 = await engine.hybridEncrypt(key1, dev.publicKey, { nonce: crypto.randomBytes(12).toString('hex') });

      // Prepare stages key without advancing committed epoch
      sim._handleKeyRotatePrepare('DEV_A', mockWs, {
        type: 'key_rotate_prepare',
        session_id: 'KRS-1',
        rotation_id: 'ROT-1',
        epoch: 2,
        encrypted_key: env1,
      });
      expect(sent.at(-1)).toEqual({
        type: 'key_rotate_prepare_ack',
        session_id: 'KRS-1',
        rotation_id: 'ROT-1',
        epoch: 2,
        status: 'ok',
      });
      expect(sim.getSessionState('DEV_A', 'KRS-1')).toMatchObject({
        keyEpoch: 1,
        hasActiveKey: false,
        hasPendingRotation: true,
        pendingRotationId: 'ROT-1',
        pendingEpoch: 2,
        status: 'ROTATING',
      });

      // Duplicate prepare is idempotent
      sim._handleKeyRotatePrepare('DEV_A', mockWs, {
        type: 'key_rotate_prepare',
        session_id: 'KRS-1',
        rotation_id: 'ROT-1',
        epoch: 2,
        encrypted_key: env1,
      });
      expect(sent.at(-1).status).toBe('ok');

      // Commit activates key and advances epoch to 2
      sim._handleKeyRotateCommit('DEV_A', mockWs, {
        type: 'key_rotate_commit',
        session_id: 'KRS-1',
        rotation_id: 'ROT-1',
        epoch: 2,
      });
      expect(sent.at(-1)).toEqual({
        type: 'key_rotate_commit_ack',
        session_id: 'KRS-1',
        rotation_id: 'ROT-1',
        epoch: 2,
        status: 'ok',
      });
      expect(sim.getSessionState('DEV_A', 'KRS-1')).toMatchObject({
        keyEpoch: 2,
        hasActiveKey: true,
        hasPendingRotation: false,
        lastCommittedRotationId: 'ROT-1',
        status: 'active',
      });

      // Duplicate commit is idempotent
      sim._handleKeyRotateCommit('DEV_A', mockWs, {
        type: 'key_rotate_commit',
        session_id: 'KRS-1',
        rotation_id: 'ROT-1',
        epoch: 2,
      });
      expect(sent.at(-1).status).toBe('ok');

      // Prepare ROT-2 then abort -> discards pending, keeps epoch 2
      const key2 = crypto.randomBytes(32);
      const env2 = await engine.hybridEncrypt(key2, dev.publicKey, { nonce: crypto.randomBytes(12).toString('hex') });
      sim._handleKeyRotatePrepare('DEV_A', mockWs, {
        type: 'key_rotate_prepare',
        session_id: 'KRS-1',
        rotation_id: 'ROT-2',
        epoch: 3,
        encrypted_key: env2,
      });
      sim._handleKeyRotateAbort('DEV_A', {
        type: 'key_rotate_abort',
        session_id: 'KRS-1',
        rotation_id: 'ROT-2',
        epoch: 3,
        reason: 'prepare_ack_timeout',
      });
      // Delayed duplicate abort is safe
      sim._handleKeyRotateAbort('DEV_A', {
        type: 'key_rotate_abort',
        session_id: 'KRS-1',
        rotation_id: 'ROT-2',
        epoch: 3,
      });
      expect(sim.getSessionState('DEV_A', 'KRS-1')).toMatchObject({
        keyEpoch: 2,
        hasPendingRotation: false,
        lastAbortedRotationId: 'ROT-2',
        status: 'active',
      });

      // Invalid prepare sends error ACK
      sim._handleKeyRotatePrepare('DEV_A', mockWs, {
        type: 'key_rotate_prepare',
        session_id: 'KRS-1',
        rotation_id: 'ROT-BAD',
        epoch: 3,
        encrypted_key: { broken: true },
      });
      expect(sent.at(-1).type).toBe('key_rotate_prepare_ack');
      expect(sent.at(-1).status).toBe('error');

      // session_sync reconciles authoritative Gateway epoch
      sim._handleSessionSync('DEV_A', {
        type: 'session_sync',
        session_id: 'KRS-1',
        committed_epoch: 5,
        status: 'active',
        pending_rotation_id: null,
        last_aborted_rotation_id: 'ROT-2',
      });
      expect(sim.getSessionState('DEV_A', 'KRS-1')).toMatchObject({
        keyEpoch: 5,
        status: 'active',
        hasPendingRotation: false,
      });

      // Raw keys never appear in events log
      const eventsJson = JSON.stringify(sim.events);
      expect(eventsJson).not.toContain(key1.toString('base64'));
      expect(eventsJson).not.toContain(key1.toString('hex'));
      expect(eventsJson).not.toContain(key2.toString('base64'));
      expect(eventsJson).not.toContain(key2.toString('hex'));
    } finally {
      if (fs.existsSync(storePath)) fs.unlinkSync(storePath);
    }
  });

  test('two VirtualIoTSimulator instances complete full D10 rotation via live WebSocket server', async () => {
    const storePathA = makeTempFile('vis_e2e_a');
    const storePathB = makeTempFile('vis_e2e_b');
    const regPath = makeTempFile('vis_e2e_reg');
    const blPath = makeTempFile('vis_e2e_bl');

    const storeA = new DeviceStore(storePathA);
    const storeB = new DeviceStore(storePathB);
    const devA = storeA.create('DevA', 'sensor', 'SIM_A');
    const devB = storeB.create('DevB', 'sensor', 'SIM_B');

    const sm = new SessionManager();
    const reg = new DeviceRegistry({ filePath: regPath });
    reg.registerDevice('SIM_A', devA.publicKey);
    reg.registerDevice('SIM_B', devB.publicKey);
    sm.authenticatedDevices.set('SIM_A', { authenticatedAt: new Date().toISOString() });
    sm.authenticatedDevices.set('SIM_B', { authenticatedAt: new Date().toISOString() });
    sm.createSession({
      sessionId: 'KRS-VIS-D10',
      sourceDevice: 'SIM_A',
      targetDevice: 'SIM_B',
      sourcePublicKey: devA.publicKey,
      targetPublicKey: devB.publicKey,
      sessionKey: crypto.randomBytes(32),
    });

    const wss = new GatewayWebSocketServer({ sessionManager: sm, deviceRegistry: reg });
    const pipe = new GatewayPipeline({
      sessionManager: sm,
      deviceRegistry: reg,
      webSocketServer: wss,
      cryptoEngine: new CryptoEngine(),
      blocklist: new Blocklist(blPath),
    });
    wss.pipeline = pipe;

    const server = http.createServer();
    wss.attach(server);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;

    const simA = new VirtualIoTSimulator({ host: '127.0.0.1', port, store: storeA });
    const simB = new VirtualIoTSimulator({ host: '127.0.0.1', port, store: storeB });

    try {
      await simA.connectWebSocket('SIM_A');
      await simB.connectWebSocket('SIM_B');

      const res = await pipe.actionExecutor.rotateSessionKey('KRS-VIS-D10');
      expect(res.success).toBe(true);
      expect(res.committed).toBe(true);
      expect(res.keyEpoch).toBe(2);

      expect(simA.getSessionState('SIM_A', 'KRS-VIS-D10')).toMatchObject({
        keyEpoch: 2,
        hasActiveKey: true,
        hasPendingRotation: false,
        status: 'active',
      });
      expect(simB.getSessionState('SIM_B', 'KRS-VIS-D10')).toMatchObject({
        keyEpoch: 2,
        hasActiveKey: true,
        hasPendingRotation: false,
        status: 'active',
      });
    } finally {
      simA.disconnectAll();
      simB.disconnectAll();
      wss.close();
      await new Promise((r) => server.close(r));
      for (const f of [storePathA, storePathB, regPath, blPath]) {
        if (fs.existsSync(f)) fs.unlinkSync(f);
      }
    }
  });
});
