'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { WebSocket } = require('ws');

const { createApp } = require('../../server');
const { DeviceRegistry } = require('../../src/devices/registry');
const {
  SUITE_CLASSIC_01,
  extractRawPublicKey,
  buildCanonicalTranscript,
  computeTranscriptHash,
  buildSigInputInit,
  buildSigInputResp,
} = require('../../src/crypto/classicProtocol');

function makeEd25519() {
  return crypto.generateKeyPairSync('ed25519');
}

function makeRawX25519Pub() {
  const { publicKey } = crypto.generateKeyPairSync('x25519');
  return extractRawPublicKey(publicKey.export({ type: 'spki', format: 'der' }), 'x25519');
}

function waitForMsg(queue, predicate, timeoutMs = 1500) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const check = () => {
      const idx = queue.findIndex(predicate);
      if (idx >= 0) {
        resolve(queue.splice(idx, 1)[0]);
        return;
      }
      if (Date.now() - start > timeoutMs) {
        reject(new Error(`Timed out waiting for WS message; queue=${JSON.stringify(queue)}`));
        return;
      }
      setTimeout(check, 10);
    };
    check();
  });
}

describe('M4 B-4.1 & B-4.2: Handshake relay & strict ciphertext relay', () => {
  let dir;
  let app;
  let server;
  let port;
  let reg;
  let kI;
  let kR;
  let kX;
  let pkI;
  let pkR;
  let pkX;
  let wsI;
  let wsR;
  let wsX;
  let qI;
  let qR;
  let qX;
  let mlInputs;

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-m4-'));
    reg = new DeviceRegistry({ filePath: path.join(dir, 'devices.json') });
    mlInputs = [];

    const mockMl = {
      analyze: async (payload) => {
        mlInputs.push(payload);
        return { threat_score: 0.05, level: 'green', confidence: 0.9, attack_label: null };
      },
      getHealth: async () => ({ status: 'healthy' }),
      getStatus: () => ({ degraded: false }),
    };

    app = createApp({
      deviceRegistry: reg,
      entropyClient: {
        getRandomBytes: async (n) => crypto.randomBytes(n),
        getHealth: async () => ({ status: 'healthy' }),
      },
    });
    app.locals.pipeline.mlClient = mockMl;
    server = http.createServer(app);
    app.locals.webSocketServer.attach(server);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;

    kI = makeEd25519();
    kR = makeEd25519();
    kX = makeEd25519();
    pkI = kI.publicKey.export({ type: 'spki', format: 'pem' });
    pkR = kR.publicKey.export({ type: 'spki', format: 'pem' });
    pkX = kX.publicKey.export({ type: 'spki', format: 'pem' });

    reg.registerDevice('DEV_I', pkI);
    reg.registerDevice('DEV_R', pkR);
    reg.registerDevice('DEV_X', pkX);
    app.locals.sessionManager.authenticatedDevices.set('DEV_I', { authenticatedAt: new Date().toISOString() });
    app.locals.sessionManager.authenticatedDevices.set('DEV_R', { authenticatedAt: new Date().toISOString() });
    app.locals.sessionManager.authenticatedDevices.set('DEV_X', { authenticatedAt: new Date().toISOString() });

    const connect = async (id) => {
      const tok = app.locals.sessionManager.issueWsToken(id, crypto.randomBytes(32), 30);
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
        headers: { Authorization: `Bearer ${tok.token}` },
      });
      const q = [];
      ws.on('message', (d) => q.push(JSON.parse(d.toString('utf8'))));
      await new Promise((res, rej) => { ws.once('open', res); ws.once('error', rej); });
      return { ws, q };
    };

    ({ ws: wsI, q: qI } = await connect('DEV_I'));
    ({ ws: wsR, q: qR } = await connect('DEV_R'));
    ({ ws: wsX, q: qX } = await connect('DEV_X'));
  });

  afterEach(async () => {
    for (const ws of [wsI, wsR, wsX]) {
      if (ws && ws.readyState === WebSocket.OPEN) ws.close();
    }
    app.locals.webSocketServer.close();
    app.locals.sessionManager.stopCleanupTimer();
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function buildValidInit(sessionId, epoch = 1) {
    const ephPkI = makeRawX25519Pub();
    const nonceI = crypto.randomBytes(32);
    const sigInput = buildSigInputInit({
      suite: SUITE_CLASSIC_01,
      offeredSuites: [SUITE_CLASSIC_01],
      sessionId,
      epoch,
      initiatorId: 'DEV_I',
      responderId: 'DEV_R',
      pkEdI: pkI,
      ephPkI,
      nonceI,
    });
    const sigI = crypto.sign(null, sigInput, kI.privateKey);
    return {
      ephPkI,
      nonceI,
      msg: {
        type: 'handshake_init',
        session_id: sessionId,
        epoch,
        suite: SUITE_CLASSIC_01,
        offered_suites: [SUITE_CLASSIC_01],
        initiator_id: 'DEV_I',
        responder_id: 'DEV_R',
        eph_pk_i: ephPkI.toString('base64'),
        nonce_i: nonceI.toString('base64'),
        sig_i: sigI.toString('base64'),
      },
    };
  }

  function buildValidResp(sessionId, ephPkI, nonceI, epoch = 1) {
    const ephPkR = makeRawX25519Pub();
    const nonceR = crypto.randomBytes(32);
    const transcript = buildCanonicalTranscript({
      suite: SUITE_CLASSIC_01,
      offeredSuites: [SUITE_CLASSIC_01],
      sessionId,
      epoch,
      initiatorId: 'DEV_I',
      responderId: 'DEV_R',
      pkEdI: pkI,
      pkEdR: pkR,
      ephPkI,
      ephPkR,
      nonceI,
      nonceR,
    });
    const tHash = computeTranscriptHash(transcript);
    const sigR = crypto.sign(null, buildSigInputResp(tHash), kR.privateKey);
    return {
      ephPkR,
      nonceR,
      msg: {
        type: 'handshake_response',
        session_id: sessionId,
        epoch,
        suite: SUITE_CLASSIC_01,
        initiator_id: 'DEV_I',
        responder_id: 'DEV_R',
        eph_pk_r: ephPkR.toString('base64'),
        nonce_r: nonceR.toString('base64'),
        sig_r: sigR.toString('base64'),
      },
    };
  }

  test('completes full 4-message handshake relay, stores zero traffic keys, relays ciphertext unchanged', async () => {
    const { session } = app.locals.sessionManager.createSessionWithArbitration({
      sourceDevice: 'DEV_I',
      targetDevice: 'DEV_R',
    });
    const sid = session.sessionId;
    const init = buildValidInit(sid);
    const resp = buildValidResp(sid, init.ephPkI, init.nonceI);
    const fp = '0123456789abcdef';

    // Application message blocked before handshake completes
    wsI.send(JSON.stringify({ type: 'device_message', session_id: sid, target: 'DEV_R', payload: 'x' }));
    const earlyErr = await waitForMsg(qI, (m) => m.type === 'error');
    expect(earlyErr.reason).toBe('handshake_incomplete');

    // 1. handshake_init
    wsI.send(JSON.stringify(init.msg));
    const gotInit = await waitForMsg(qR, (m) => m.type === 'handshake_init');
    expect(gotInit.eph_pk_i).toBe(init.msg.eph_pk_i);
    expect(gotInit.pk_ed_i).toBe(extractRawPublicKey(pkI, 'ed25519').toString('base64'));

    // Idempotent duplicate handshake_init is silently ignored
    wsI.send(JSON.stringify(init.msg));

    // 2. handshake_response
    wsR.send(JSON.stringify(resp.msg));
    const gotResp = await waitForMsg(qI, (m) => m.type === 'handshake_response');
    expect(gotResp.eph_pk_r).toBe(resp.msg.eph_pk_r);

    // 3. handshake_confirm
    const confirmI = crypto.randomBytes(32).toString('base64');
    wsI.send(JSON.stringify({
      type: 'handshake_confirm', session_id: sid, epoch: 1, confirm_i: confirmI, key_fp: fp,
    }));
    const gotConfirm = await waitForMsg(qR, (m) => m.type === 'handshake_confirm');
    expect(gotConfirm.confirm_i).toBe(confirmI);

    // 4. handshake_ready
    const confirmR = crypto.randomBytes(32).toString('base64');
    wsR.send(JSON.stringify({
      type: 'handshake_ready', session_id: sid, epoch: 1, confirm_r: confirmR, key_fp: fp,
    }));
    const gotReady = await waitForMsg(qI, (m) => m.type === 'handshake_ready');
    expect(gotReady.confirm_r).toBe(confirmR);

    // Gateway metadata is ACTIVE with zero traffic keys
    const sAfter = app.locals.sessionManager.getSession(sid);
    expect(sAfter.handshakeState).toBe('ACTIVE');
    expect(sAfter.status).toBe('active');
    expect(sAfter.keyFp).toBe(fp);
    expect(sAfter.sessionKey).toBeUndefined();
    expect(sAfter.previousKey).toBeUndefined();

    // B-4.2: Ciphertext relay preserves every encrypted envelope field unchanged
    const ct = crypto.randomBytes(48).toString('base64');
    const nonce = crypto.randomBytes(12).toString('base64');
    const tag = crypto.randomBytes(16).toString('base64');
    wsI.send(JSON.stringify({
      type: 'device_message',
      message_id: 'MSG-E2E1',
      session_id: sid,
      target: 'DEV_R',
      suite: SUITE_CLASSIC_01,
      epoch: 1,
      direction: 0,
      seq: 0,
      nonce,
      ciphertext: ct,
      tag,
    }));
    const relayed = await waitForMsg(qR, (m) => m.type === 'device_message');
    expect(relayed.ciphertext).toBe(ct);
    expect(relayed.nonce).toBe(nonce);
    expect(relayed.tag).toBe(tag);
    expect(relayed.seq).toBe(0);
    expect(relayed.epoch).toBe(1);
    expect(relayed.direction).toBe(0);
    expect(relayed.suite).toBe(SUITE_CLASSIC_01);

    // Wrong direction rejected
    wsI.send(JSON.stringify({
      type: 'device_message', session_id: sid, target: 'DEV_R', epoch: 1, direction: 1, ciphertext: ct,
    }));
    expect((await waitForMsg(qI, (m) => m.type === 'error')).reason).toBe('direction_mismatch');

    // Wrong epoch rejected
    wsI.send(JSON.stringify({
      type: 'device_message', session_id: sid, target: 'DEV_R', epoch: 99, direction: 0, ciphertext: ct,
    }));
    expect((await waitForMsg(qI, (m) => m.type === 'error')).reason).toBe('epoch_mismatch');

    // Unauthorized non-participant rejected
    wsX.send(JSON.stringify({
      type: 'device_message', session_id: sid, target: 'DEV_R', epoch: 1, direction: 0, ciphertext: ct,
    }));
    expect((await waitForMsg(qX, (m) => m.type === 'error')).reason).toBe('sender_not_session_participant');

    // ROTATING barrier blocks application messages
    app.locals.sessionManager.setStatus(sid, 'ROTATING');
    wsI.send(JSON.stringify({
      type: 'device_message', session_id: sid, target: 'DEV_R', epoch: 1, direction: 0, ciphertext: ct,
    }));
    expect((await waitForMsg(qI, (m) => m.type === 'error')).reason).toBe('session_rotating');

    // Tombstoned session rejected permanently
    app.locals.sessionManager.terminateSession(sid);
    wsI.send(JSON.stringify({
      type: 'device_message', session_id: sid, target: 'DEV_R', epoch: 1, direction: 0, ciphertext: ct,
    }));
    expect((await waitForMsg(qI, (m) => m.type === 'error')).reason).toBe('session_permanently_terminated');

    // ML never received ciphertext or secret key material
    for (const inp of mlInputs) {
      expect(inp.plaintext).toBe('');
      expect(inp.ciphertext).toBeUndefined();
    }
  });

  test('rejects invalid signatures, wrong ordering, key_fp mismatch, wrong sender, and tombstoned handshake', async () => {
    const { session } = app.locals.sessionManager.createSessionWithArbitration({
      sourceDevice: 'DEV_I',
      targetDevice: 'DEV_R',
    });
    const sid = session.sessionId;
    const init = buildValidInit(sid);

    // Wrong ordering: response before init
    wsR.send(JSON.stringify({
      type: 'handshake_response',
      session_id: sid,
      epoch: 1,
      suite: SUITE_CLASSIC_01,
      eph_pk_r: makeRawX25519Pub().toString('base64'),
      nonce_r: crypto.randomBytes(32).toString('base64'),
      sig_r: crypto.randomBytes(64).toString('base64'),
    }));
    expect((await waitForMsg(qR, (m) => m.type === 'error')).reason).toBe('unexpected_handshake_state');

    // Invalid Ed25519 signature
    const badSig = Buffer.from(init.msg.sig_i, 'base64');
    badSig[0] ^= 0xff;
    wsI.send(JSON.stringify({ ...init.msg, sig_i: badSig.toString('base64') }));
    expect((await waitForMsg(qI, (m) => m.type === 'error')).reason).toBe('invalid_signature');

    // Unauthorized sender (DEV_X)
    wsX.send(JSON.stringify(init.msg));
    expect((await waitForMsg(qX, (m) => m.type === 'error')).reason).toBe('unauthorized_sender');

    // Advance cleanly to confirm, then send mismatched key_fp on handshake_ready
    wsI.send(JSON.stringify(init.msg));
    await waitForMsg(qR, (m) => m.type === 'handshake_init');
    const resp = buildValidResp(sid, init.ephPkI, init.nonceI);
    wsR.send(JSON.stringify(resp.msg));
    await waitForMsg(qI, (m) => m.type === 'handshake_response');
    wsI.send(JSON.stringify({
      type: 'handshake_confirm', session_id: sid, epoch: 1,
      confirm_i: crypto.randomBytes(32).toString('base64'), key_fp: 'aaaaaaaaaaaaaaaa',
    }));
    await waitForMsg(qR, (m) => m.type === 'handshake_confirm');
    wsR.send(JSON.stringify({
      type: 'handshake_ready', session_id: sid, epoch: 1,
      confirm_r: crypto.randomBytes(32).toString('base64'), key_fp: 'bbbbbbbbbbbbbbbb',
    }));
    expect((await waitForMsg(qR, (m) => m.type === 'error')).reason).toBe('key_fp_mismatch');

    // Tombstoned session rejects handshake messages
    app.locals.sessionManager.terminateSession(sid);
    wsI.send(JSON.stringify(init.msg));
    expect((await waitForMsg(qI, (m) => m.type === 'error')).reason).toBe('session_permanently_terminated');
  });
});
