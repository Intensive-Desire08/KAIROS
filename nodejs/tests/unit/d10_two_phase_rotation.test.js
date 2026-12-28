'use strict';

const crypto = require('crypto');
const http = require('http');
const os = require('os');
const path = require('path');
const fs = require('fs');
const WebSocket = require('ws');

const { ActionExecutor } = require('../../src/policy/actions');
const { SessionManager } = require('../../src/sessions/manager');
const { CryptoEngine } = require('../../src/crypto/cryptoEngine');
const { GatewayPipeline } = require('../../src/gateway/pipeline');
const { GatewayWebSocketServer } = require('../../src/websocket/server');
const { DeviceRegistry } = require('../../src/devices/registry');
const { Blocklist } = require('../../src/policy/blocklist');

function makeKeyPair() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function makeTwoPhaseExecutor(opts = {}) {
  const sm = opts.sessionManager || new SessionManager();
  const events = [];
  let exec;
  const ws = opts.webSocketServer || {
    notifyDevice: async (id, msg) => {
      events.push({ id, msg });
      if (opts.onNotify) {
        return opts.onNotify(exec, id, msg);
      }
      if (msg.type === 'key_rotate_trigger') {
        exec.handlePrepareAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: '0123456789abcdef' });
      } else if (msg.type === 'key_rotate_commit') {
        exec.handleCommitAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok' });
      }
      return true;
    },
  };
  exec = new ActionExecutor({
    sessionManager: sm,
    cryptoEngine: new CryptoEngine(),
    entropyPool: opts.entropyPool || { getRandomBytes: async (n) => crypto.randomBytes(n) },
    webSocketServer: ws,
    rotationAckTimeoutMs: opts.ackTimeoutMs ?? 40,
    rotationMaxRetries: opts.maxRetries ?? 2,
    rotationRetryDelayMs: opts.retryDelayMs ?? 10,
  });
  return { exec, sm, events };
}

describe('D10: Two-phase key rotation with ROTATING traffic barrier', () => {
  test('successful two-device prepare and commit advances both to same epoch and clears barrier', async () => {
    const { exec, sm, events } = makeTwoPhaseExecutor();
    const oldKey = crypto.randomBytes(32);
    sm.createSession({ sessionId: 'S-OK', sourceDevice: 'devA', targetDevice: 'devB', sessionKey: oldKey });

    const res = await exec.rotateSessionKey('S-OK');
    const sess = sm.getSession('S-OK');

    expect(res.success).toBe(true);
    expect(res.committed).toBe(true);
    expect(res.keyEpoch).toBe(2);
    expect(sess.keyEpoch).toBe(2);
    expect(sess.status).toBe('active');
    expect(sess.pendingRotation).toBeNull();
    expect(sess.sessionKey).toBeUndefined();
    expect(sess.previousKey).toBeUndefined();
    expect(sess.committedEpoch).toBe(2);

    const commits = events.filter((e) => e.msg.type === 'key_rotate_commit');
    expect(commits.length).toBe(2);
    expect(commits[0].msg.epoch).toBe(2);
    expect(commits[1].msg.epoch).toBe(2);
    expect(commits[0].msg.rotation_id).toBe(commits[1].msg.rotation_id);

    // Ensure zero traffic keys exist in AuditLedger
    const ledgerJson = JSON.stringify(exec.auditLedger.getEntries());
    expect(ledgerJson).not.toContain('encrypted_key');
  });

  test('blocks application messages in both directions across Pipeline and WebSocket while ROTATING', async () => {
    const tmpDir = os.tmpdir();
    const regPath = path.join(tmpDir, `kairos_d10_reg_${Date.now()}.json`);
    const blPath = path.join(tmpDir, `kairos_d10_bl_${Date.now()}.json`);
    const sm = new SessionManager();
    const reg = new DeviceRegistry({ filePath: regPath });
    const kA = makeKeyPair();
    const kB = makeKeyPair();
    reg.registerDevice('A', kA.publicKey);
    reg.registerDevice('B', kB.publicKey);
    sm.authenticatedDevices.set('A', { authenticatedAt: new Date().toISOString() });
    sm.authenticatedDevices.set('B', { authenticatedAt: new Date().toISOString() });
    sm.createSession({ sessionId: 'S-BARRIER', sourceDevice: 'A', targetDevice: 'B', sessionKey: crypto.randomBytes(32) });

    const wss = new GatewayWebSocketServer({ sessionManager: sm, deviceRegistry: reg });
    const pipe = new GatewayPipeline({
      sessionManager: sm,
      deviceRegistry: reg,
      webSocketServer: wss,
      blocklist: new Blocklist(blPath),
    });
    wss.pipeline = pipe;

    const server = http.createServer();
    wss.attach(server);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;

    const connect = (id) => new Promise((resolve) => {
      const issued = sm.issueWsToken(id, crypto.randomBytes(32), 30);
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
        headers: { Authorization: `Bearer ${issued.token}` },
      });
      const msgs = [];
      ws.on('message', (d) => msgs.push(JSON.parse(d.toString())));
      ws.on('open', () => resolve({ ws, msgs }));
    });
    const waitMsg = async (arr, fn) => {
      const t = Date.now();
      while (Date.now() - t < 1500) {
        const hit = arr.find(fn);
        if (hit) return hit;
        await new Promise((r) => setTimeout(r, 15));
      }
      return null;
    };

    const cA = await connect('A');
    const cB = await connect('B');
    try {
      sm.setStatus('S-BARRIER', 'ROTATING');

      // Direct pipeline path blocked
      const pAB = await pipe.processTraffic({ sessionId: 'S-BARRIER', source: 'A', target: 'B', byteLength: 50 });
      const pBA = await pipe.processTraffic({ sessionId: 'S-BARRIER', source: 'B', target: 'A', byteLength: 50 });
      expect(pAB.allowed).toBe(false);
      expect(pAB.reason).toBe('session_rotating');
      expect(pBA.allowed).toBe(false);
      expect(pBA.reason).toBe('session_rotating');

      // WebSocket path blocked in BOTH directions with explicit sender-visible error
      cA.ws.send(JSON.stringify({ type: 'device_message', message_id: 'M-AB', session_id: 'S-BARRIER', source_device: 'A', destination_device: 'B', payload: { x: 1 } }));
      cB.ws.send(JSON.stringify({ type: 'device_message', message_id: 'M-BA', session_id: 'S-BARRIER', source_device: 'B', destination_device: 'A', payload: { x: 2 } }));

      const errA = await waitMsg(cA.msgs, (m) => m.type === 'error' && m.message_id === 'M-AB');
      const errB = await waitMsg(cB.msgs, (m) => m.type === 'error' && m.message_id === 'M-BA');
      expect(errA && errA.reason).toBe('session_rotating');
      expect(errB && errB.reason).toBe('session_rotating');

      // Control message (session_sync) STILL allowed during ROTATING
      cA.ws.send(JSON.stringify({ type: 'session_sync', session_id: 'S-BARRIER' }));
      const sync = await waitMsg(cA.msgs, (m) => m.type === 'session_sync');
      expect(sync && sync.status).toBe('ROTATING');
      expect(sync && sync.committed_epoch).toBe(1);
    } finally {
      cA.ws.close();
      cB.ws.close();
      wss.close();
      await new Promise((r) => server.close(r));
      for (const f of [regPath, blPath]) if (fs.existsSync(f)) fs.unlinkSync(f);
    }
  });

  test('one participant offline during prepare aborts cleanly, keeps old key, sends abort', async () => {
    const { exec, sm, events } = makeTwoPhaseExecutor({
      onNotify: async (e, id, msg) => {
        if (id === 'devB') return false; // offline
        if (msg.type === 'key_rotate_trigger') {
          e.handlePrepareAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: '0123456789abcdef' });
        }
        return true;
      },
    });
    const oldKey = crypto.randomBytes(32);
    sm.createSession({ sessionId: 'S-PART-PREP', sourceDevice: 'devA', targetDevice: 'devB', sessionKey: oldKey });

    const res = await exec.rotateSessionKey('S-PART-PREP');
    const sess = sm.getSession('S-PART-PREP');

    expect(res.success).toBe(false);
    expect(res.committed).toBe(false);
    expect(res.error_code).toBe('PARTIAL_DELIVERY');
    expect(sess.sessionKey).toBeUndefined();
    expect(sess.keyEpoch).toBe(1);
    expect(sess.rotationCount).toBe(0);
    expect(sess.status).toBe('active');
    expect(events.some((e) => e.id === 'devA' && e.msg.type === 'key_rotate_abort')).toBe(true);
  });

  test('one participant missing commit exhausts retries and terminates session for re-auth', async () => {
    const { exec, sm, events } = makeTwoPhaseExecutor({
      maxRetries: 1,
      ackTimeoutMs: 30,
      onNotify: async (e, id, msg) => {
        if (msg.type === 'key_rotate_trigger') {
          e.handlePrepareAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: '0123456789abcdef' });
          return true;
        }
        if (msg.type === 'key_rotate_commit' && id === 'devA') {
          e.handleCommitAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok' });
          return true;
        }
        return false; // devB misses commit
      },
    });
    sm.createSession({ sessionId: 'S-MISS-COMMIT', sourceDevice: 'devA', targetDevice: 'devB', sessionKey: crypto.randomBytes(32) });

    const res = await exec.rotateSessionKey('S-MISS-COMMIT');
    expect(res.success).toBe(false);
    expect(res.terminated).toBe(true);
    expect(res.error_code).toBe('COMMIT_RECONCILIATION_FAILED');
    expect(sm.getSession('S-MISS-COMMIT')).toBeNull();
    expect(events.filter((e) => e.msg.type === 'session_terminated_rotation_failed').length).toBe(2);
  });

  test('rejects spoofed participant identity and ignores duplicate/stale ACKs', async () => {
    const { exec, sm } = makeTwoPhaseExecutor({
      onNotify: async (_e, _id, _msg) => true,
    });
    sm.createSession({ sessionId: 'S-ACK-SEC', sourceDevice: 'devA', targetDevice: 'devB', sessionKey: crypto.randomBytes(32) });

    const rotPromise = exec.rotateSessionKey('S-ACK-SEC');
    await new Promise((r) => setTimeout(r, 10));
    const pending = sm.getSession('S-ACK-SEC').pendingRotation;

    // Spoofed device claiming to be devA in message body
    const spoofed = exec.handlePrepareAck('evilDevice', {
      session_id: 'S-ACK-SEC',
      deviceId: 'devA',
      rotation_id: pending.rotationId,
      epoch: pending.targetEpoch,
      status: 'ok',
    });
    expect(spoofed.accepted).toBe(false);
    expect(spoofed.reason).toBe('unauthorized_participant');

    // Stale rotation_id / wrong epoch
    const stale = exec.handlePrepareAck('devA', {
      session_id: 'S-ACK-SEC',
      rotation_id: 'ROT-OLD',
      epoch: 1,
      status: 'ok',
    });
    expect(stale.accepted).toBe(false);
    expect(stale.reason).toBe('stale_or_mismatched_ack');

    // Valid prepare ACK + duplicate (idempotent)
    expect(exec.handlePrepareAck('devA', { session_id: 'S-ACK-SEC', rotation_id: pending.rotationId, epoch: 2, status: 'ok', key_fp: '0123456789abcdef' }).accepted).toBe(true);
    expect(exec.handlePrepareAck('devA', { session_id: 'S-ACK-SEC', rotation_id: pending.rotationId, epoch: 2, status: 'ok', key_fp: '0123456789abcdef' }).duplicate).toBe(true);
    expect(exec.handlePrepareAck('devB', { session_id: 'S-ACK-SEC', rotation_id: pending.rotationId, epoch: 2, status: 'ok', key_fp: '0123456789abcdef' }).accepted).toBe(true);

    // Wait for commit phase
    await new Promise((r) => setTimeout(r, 10));
    exec.handleCommitAck('devA', { session_id: 'S-ACK-SEC', rotation_id: pending.rotationId, epoch: 2, status: 'ok' });
    expect(exec.handleCommitAck('devA', { session_id: 'S-ACK-SEC', rotation_id: pending.rotationId, epoch: 2, status: 'ok' }).duplicate).toBe(true);
    exec.handleCommitAck('devB', { session_id: 'S-ACK-SEC', rotation_id: pending.rotationId, epoch: 2, status: 'ok' });

    const res = await rotPromise;
    expect(res.success).toBe(true);
    expect(res.committed).toBe(true);
  });

  test('revocation during prepare and during commit immediately aborts rotation', async () => {
    // Revoke during prepare
    const t1 = makeTwoPhaseExecutor({
      ackTimeoutMs: 500,
      onNotify: async () => true,
    });
    t1.sm.createSession({ sessionId: 'S-REV-PREP', sourceDevice: 'devA', targetDevice: 'devB', sessionKey: crypto.randomBytes(32) });
    const p1 = t1.exec.rotateSessionKey('S-REV-PREP');
    await new Promise((r) => setTimeout(r, 10));
    t1.sm.terminateSession('S-REV-PREP');
    const r1 = await p1;
    expect(r1.success).toBe(false);
    expect(r1.error_code).toBe('SESSION_INVALID_BEFORE_COMMIT');

    // Revoke during commit
    const t2 = makeTwoPhaseExecutor({
      ackTimeoutMs: 500,
      onNotify: async (e, id, msg) => {
        if (msg.type === 'key_rotate_trigger') {
          e.handlePrepareAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: '0123456789abcdef' });
        }
        return true;
      },
    });
    t2.sm.createSession({ sessionId: 'S-REV-COMMIT', sourceDevice: 'devA', targetDevice: 'devB', sessionKey: crypto.randomBytes(32) });
    const p2 = t2.exec.rotateSessionKey('S-REV-COMMIT');
    await new Promise((r) => setTimeout(r, 10));
    t2.sm.terminateSession('S-REV-COMMIT');
    const r2 = await p2;
    expect(r2.success).toBe(false);
    expect(r2.error_code).toBe('SESSION_INVALID_DURING_COMMIT');
  });

  test('reconnect reconciliation re-delivers pending commit and finishes rotation', async () => {
    const { exec, sm, events } = makeTwoPhaseExecutor({
      ackTimeoutMs: 250,
      maxRetries: 0,
      onNotify: async (e, id, msg) => {
        if (msg.type === 'key_rotate_trigger') {
          e.handlePrepareAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: '0123456789abcdef' });
          return true;
        }
        if (msg.type === 'key_rotate_commit' && id === 'devA') {
          e.handleCommitAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok' });
          return true;
        }
        if (msg.type === 'key_rotate_commit' && id === 'devB') {
          return false; // offline initially
        }
        return true;
      },
    });
    sm.createSession({ sessionId: 'S-RECON', sourceDevice: 'devA', targetDevice: 'devB', sessionKey: crypto.randomBytes(32) });
    const rotPromise = exec.rotateSessionKey('S-RECON');

    // Simulate devB reconnecting and sending commit ACK upon receiving re-delivered commit
    await new Promise((r) => setTimeout(r, 30));
    await exec.reconcileDeviceOnReconnect('devB');
    const redelivered = events.filter((e) => e.id === 'devB' && e.msg.type === 'key_rotate_commit').at(-1);
    expect(redelivered).toBeTruthy();
    exec.handleCommitAck('devB', {
      session_id: 'S-RECON',
      rotation_id: redelivered.msg.rotation_id,
      epoch: redelivered.msg.epoch,
      status: 'ok',
    });

    const res = await rotPromise;
    expect(res.success).toBe(true);
    expect(res.committed).toBe(true);
    expect(sm.getSession('S-RECON').status).toBe('active');
  });

  test('concurrent rotation requests coalesce while ROTATING', async () => {
    const { exec, sm } = makeTwoPhaseExecutor({
      ackTimeoutMs: 200,
      onNotify: async () => true,
    });
    sm.createSession({ sessionId: 'S-CONC-D10', sourceDevice: 'devA', targetDevice: 'devB', sessionKey: crypto.randomBytes(32) });
    const p1 = exec.rotateSessionKey('S-CONC-D10');
    const r2 = await exec.rotateSessionKey('S-CONC-D10');
    expect(r2).toEqual({ success: false, skipped: true, reason: 'rotation_in_progress' });

    await new Promise((r) => setTimeout(r, 10));
    const pending = sm.getSession('S-CONC-D10').pendingRotation;
    exec.handlePrepareAck('devA', { session_id: 'S-CONC-D10', rotation_id: pending.rotationId, epoch: 2, status: 'ok', key_fp: '0123456789abcdef' });
    exec.handlePrepareAck('devB', { session_id: 'S-CONC-D10', rotation_id: pending.rotationId, epoch: 2, status: 'ok', key_fp: '0123456789abcdef' });
    await new Promise((r) => setTimeout(r, 10));
    exec.handleCommitAck('devA', { session_id: 'S-CONC-D10', rotation_id: pending.rotationId, epoch: 2, status: 'ok' });
    exec.handleCommitAck('devB', { session_id: 'S-CONC-D10', rotation_id: pending.rotationId, epoch: 2, status: 'ok' });

    const r1 = await p1;
    expect(r1.success).toBe(true);
    expect(sm.getSession('S-CONC-D10').rotationCount).toBe(1);
  });
});
