'use strict';

/**
 * Phase C / C3-A Security Remediation Regression Tests
 * Covers:
 * - C3-01: EndpointSession legal state transitions & explicit field bindings
 * - C3-02: decryptApplicationMessage() pre-decrypt session_id / sessionId check
 * - C3-03: ActionExecutor.handlePrepareAck() mandatory 16-hex key_fp
 */

const crypto = require('crypto');
const { EndpointSession } = require('../../../scripts/lib/endpointSession');
const { ActionExecutor } = require('../../src/policy/actions');
const { SessionManager } = require('../../src/sessions/manager');

function makeEd25519() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function makePair(sessionId = 'KRS-C3A-01') {
  const kA = makeEd25519();
  const kB = makeEd25519();
  const esA = new EndpointSession({
    sessionId,
    deviceId: 'DEV_A',
    peerId: 'DEV_B',
    ed25519PrivateKey: kA.privateKey,
    ed25519PublicKey: kA.publicKey,
    peerEd25519PublicKey: kB.publicKey,
  });
  const esB = new EndpointSession({
    sessionId,
    deviceId: 'DEV_B',
    peerId: 'DEV_A',
    ed25519PrivateKey: kB.privateKey,
    ed25519PublicKey: kB.publicKey,
    peerEd25519PublicKey: kA.publicKey,
  });
  return { kA, kB, esA, esB };
}

function completeInitialHandshake(esA, esB) {
  const init = esA.startHandshake({ epoch: 1 });
  const resp = esB.handleHandshakeInit(init);
  const conf = esA.handleHandshakeResponse(resp);
  const ready = esB.handleHandshakeConfirm(conf);
  esA.handleHandshakeReady(ready);
}

describe('C3-01: EndpointSession handshake state & field binding validation', () => {
  test('valid epoch-1 handshake from IDLE and multi-epoch D10 progression (1 -> 2 -> 3)', () => {
    const { esA, esB } = makePair();
    completeInitialHandshake(esA, esB);
    expect(esA.state).toBe('ACTIVE');
    expect(esB.state).toBe('ACTIVE');
    expect(esA.activeEpoch).toBe(1);

    // Epoch 2 rotation handshake
    const i2 = esA.startHandshake({ epoch: 2, rotationId: 'ROT-0002' });
    const r2 = esB.handleHandshakeInit(i2);
    const c2 = esA.handleHandshakeResponse(r2);
    const rd2 = esB.handleHandshakeConfirm(c2);
    expect(esA.handleHandshakeReady(rd2).staged).toBe(true);
    expect(esA.activateStagedEpoch('ROT-0002', 2).ok).toBe(true);
    expect(esB.activateStagedEpoch('ROT-0002', 2).ok).toBe(true);
    expect(esA.activeEpoch).toBe(2);
    expect(esB.activeEpoch).toBe(2);

    // Epoch 3 rotation handshake
    const i3 = esA.startHandshake({ epoch: 3, rotationId: 'ROT-0003' });
    const r3 = esB.handleHandshakeInit(i3);
    const c3 = esA.handleHandshakeResponse(r3);
    const rd3 = esB.handleHandshakeConfirm(c3);
    expect(esA.handleHandshakeReady(rd3).staged).toBe(true);
    expect(esA.activateStagedEpoch('ROT-0003', 3).ok).toBe(true);
    expect(esB.activateStagedEpoch('ROT-0003', 3).ok).toBe(true);
    expect(esA.activeEpoch).toBe(3);
  });

  test('rejects epoch-1 handshake_init while ACTIVE without overwriting state', () => {
    const { kA, esA, esB } = makePair();
    completeInitialHandshake(esA, esB);
    const activeKeyFp = esB.activeKeyFp;

    const rogue = new EndpointSession({
      sessionId: 'KRS-C3A-01',
      deviceId: 'DEV_A',
      peerId: 'DEV_B',
      ed25519PrivateKey: kA.privateKey,
      ed25519PublicKey: kA.publicKey,
    });
    const staleInit = rogue.startHandshake({ epoch: 1 });
    expect(() => esB.handleHandshakeInit(staleInit)).toThrow(/unexpected_handshake_init_state/);
    expect(esB.state).toBe('ACTIVE');
    expect(esB.activeKeyFp).toBe(activeKeyFp);
    expect(esB.pendingHandshake).toBeNull();
  });

  test('rejects mismatched session_id, epoch, rotation_id, suite, and participants across all 4 handlers', () => {
    const { esA, esB } = makePair();
    const init = esA.startHandshake({ epoch: 1 });

    expect(() => esB.handleHandshakeInit({ ...init, session_id: 'WRONG' })).toThrow(/session_id_mismatch/);
    expect(() => esB.handleHandshakeInit({ ...init, suite: 'KAIROS-HYBRID-01' })).toThrow(/suite_mismatch/);
    expect(() => esB.handleHandshakeInit({ ...init, initiator_id: 'EVIL' })).toThrow(/participant_mismatch/);
    expect(() => esB.handleHandshakeInit({ ...init, responder_id: 'EVIL' })).toThrow(/participant_mismatch/);
    expect(() => esB.handleHandshakeInit({ ...init, rotation_id: 'ROT-UNEXPECTED' })).toThrow(/unexpected_rotation_id/);
    expect(esB.state).toBe('IDLE');

    const resp = esB.handleHandshakeInit(init);
    expect(() => esA.handleHandshakeResponse({ ...resp, session_id: 'WRONG' })).toThrow(/session_id_mismatch/);
    expect(() => esA.handleHandshakeResponse({ ...resp, epoch: 99 })).toThrow(/epoch_mismatch/);
    expect(() => esA.handleHandshakeResponse({ ...resp, rotation_id: 'ROT-FAKE' })).toThrow(/rotation_id_mismatch/);
    expect(() => esA.handleHandshakeResponse({ ...resp, suite: 'KAIROS-HYBRID-01' })).toThrow(/suite_mismatch/);

    const conf = esA.handleHandshakeResponse(resp);
    expect(() => esB.handleHandshakeConfirm({ ...conf, session_id: 'WRONG' })).toThrow(/session_id_mismatch/);
    expect(() => esB.handleHandshakeConfirm({ ...conf, epoch: 99 })).toThrow(/epoch_mismatch/);
    expect(() => esB.handleHandshakeConfirm({ ...conf, rotation_id: 'ROT-FAKE' })).toThrow(/rotation_id_mismatch/);
    expect(esB.state).toBe('RESPONSE_SENT');

    const ready = esB.handleHandshakeConfirm(conf);
    expect(() => esA.handleHandshakeReady({ ...ready, session_id: 'WRONG' })).toThrow(/session_id_mismatch/);
    expect(() => esA.handleHandshakeReady({ ...ready, epoch: 99 })).toThrow(/epoch_mismatch/);
    expect(() => esA.handleHandshakeReady({ ...ready, rotation_id: 'ROT-FAKE' })).toThrow(/rotation_id_mismatch/);
    expect(esA.state).toBe('CONFIRM_SENT');

    // Valid ready completes cleanly
    expect(esA.handleHandshakeReady(ready).active).toBe(true);
    expect(esA.state).toBe('ACTIVE');
  });

  test('C3-A-R: rejects missing/null/empty session_id across all 4 handlers without mutating state', () => {
    const { esA, esB } = makePair();
    const init = esA.startHandshake({ epoch: 1 });

    for (const bad of [undefined, null, '']) {
      expect(() => esB.handleHandshakeInit({ ...init, session_id: bad })).toThrow(/session_id_mismatch/);
    }
    expect(esB.state).toBe('IDLE');
    expect(esB.pendingHandshake).toBeNull();

    const resp = esB.handleHandshakeInit(init);
    for (const bad of [undefined, null, '']) {
      expect(() => esA.handleHandshakeResponse({ ...resp, session_id: bad })).toThrow(/session_id_mismatch/);
    }
    expect(esA.state).toBe('INIT_SENT');

    const conf = esA.handleHandshakeResponse(resp);
    for (const bad of [undefined, null, '']) {
      expect(() => esB.handleHandshakeConfirm({ ...conf, session_id: bad })).toThrow(/session_id_mismatch/);
    }
    expect(esB.state).toBe('RESPONSE_SENT');

    const ready = esB.handleHandshakeConfirm(conf);
    for (const bad of [undefined, null, '']) {
      expect(() => esA.handleHandshakeReady({ ...ready, session_id: bad })).toThrow(/session_id_mismatch/);
    }
    expect(esA.state).toBe('CONFIRM_SENT');
  });

  test('C3-A-R: rejects second epoch>=2 handshake_init while pendingHandshake already exists', () => {
    const { kA, esA, esB } = makePair();
    completeInitialHandshake(esA, esB);
    const activeFp = esB.activeKeyFp;

    const i2a = esA.startHandshake({ epoch: 2, rotationId: 'ROT-FIRST' });
    esB.handleHandshakeInit(i2a);
    const origPending = esB.pendingHandshake;
    expect(origPending).not.toBeNull();
    expect(origPending.rotationId).toBe('ROT-FIRST');

    const secondInit = new EndpointSession({
      sessionId: 'KRS-C3A-01',
      deviceId: 'DEV_A',
      peerId: 'DEV_B',
      ed25519PrivateKey: kA.privateKey,
      ed25519PublicKey: kA.publicKey,
    }).startHandshake({ epoch: 2, rotationId: 'ROT-SECOND' });

    expect(() => esB.handleHandshakeInit(secondInit)).toThrow(/pending_handshake_exists/);
    expect(esB.pendingHandshake).toBe(origPending);
    expect(esB.pendingHandshake.rotationId).toBe('ROT-FIRST');
    expect(esB.state).toBe('ACTIVE');
    expect(esB.activeKeyFp).toBe(activeFp);
  });
});

describe('C3-02: Application envelope session binding', () => {
  test('rejects mismatched/conflicting session_id & sessionId aliases without incrementing failure tracker', async () => {
    const { esA, esB } = makePair('KRS-C3A-ENV');
    completeInitialHandshake(esA, esB);

    const env = esA.encryptApplicationMessage('hello-c3a');
    expect(esB.receiver.failureTracker.totalFailures).toBe(0);

    const bad1 = await esB.decryptApplicationMessage({ ...env, session_id: 'OTHER-SESSION' });
    expect(bad1).toEqual({ accepted: false, reason: 'session_mismatch' });
    expect(esB.receiver.failureTracker.totalFailures).toBe(0);

    const bad2 = await esB.decryptApplicationMessage({ ...env, sessionId: 'OTHER-SESSION' });
    expect(bad2).toEqual({ accepted: false, reason: 'session_mismatch' });
    expect(esB.receiver.failureTracker.totalFailures).toBe(0);

    const conflict = await esB.decryptApplicationMessage({
      ...env, session_id: 'KRS-C3A-ENV', sessionId: 'OTHER-SESSION',
    });
    expect(conflict).toEqual({ accepted: false, reason: 'session_mismatch' });
    expect(esB.receiver.failureTracker.totalFailures).toBe(0);

    const okBoth = await esB.decryptApplicationMessage({
      ...env, session_id: 'KRS-C3A-ENV', sessionId: 'KRS-C3A-ENV',
    });
    expect(okBoth.accepted).toBe(true);
    expect(okBoth.plaintext.toString('utf8')).toBe('hello-c3a');

    // Only camelCase alias on a fresh seq
    const env2 = esA.encryptApplicationMessage('hello-camel');
    const okCamel = await esB.decryptApplicationMessage({ ...env2, sessionId: 'KRS-C3A-ENV' });
    expect(okCamel.accepted).toBe(true);
    expect(okCamel.plaintext.toString('utf8')).toBe('hello-camel');
  });
});

describe('C3-03: Mandatory 16-hex key_fp in ActionExecutor.handlePrepareAck()', () => {
  test('rejects missing or malformed key_fp and prevents reaching COMMIT_DECISION', async () => {
    const sm = new SessionManager();
    sm.createSession({ sessionId: 'KRS-C3A-FP', sourceDevice: 'devA', targetDevice: 'devB' });

    let prepareAttempted = null;
    const exec = new ActionExecutor({
      sessionManager: sm,
      entropyPool: { getRandomBytes: async (n) => crypto.randomBytes(n) },
      rotationAckTimeoutMs: 40,
      rotationMaxRetries: 0,
      rotationRetryDelayMs: 0,
      webSocketServer: {
        notifyDevice: async (id, msg) => {
          if (msg.type === 'key_rotate_trigger') {
            prepareAttempted = {
              missing: exec.handlePrepareAck(id, {
                session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok',
              }),
              short: exec.handlePrepareAck(id, {
                session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: 'abcd',
              }),
              nonHex: exec.handlePrepareAck(id, {
                session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: 'zzzzzzzzzzzzzzzz',
              }),
            };
          }
          return true;
        },
      },
    });

    const res = await exec.rotateSessionKey('KRS-C3A-FP');
    expect(prepareAttempted.missing).toEqual({ accepted: false, reason: 'missing_key_fp' });
    expect(prepareAttempted.short).toEqual({ accepted: false, reason: 'invalid_key_fp' });
    expect(prepareAttempted.nonHex).toEqual({ accepted: false, reason: 'invalid_key_fp' });
    expect(res.success).toBe(false);
    expect(res.committed).toBe(false);
    expect(sm.getSession('KRS-C3A-FP').committedEpoch).toBe(1);
  });
});
